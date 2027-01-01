package com.apkpatcher.patcher

import com.apkpatcher.analyzer.invokeArgRegisters
import org.jf.dexlib2.Opcode
import org.jf.dexlib2.builder.Label
import org.jf.dexlib2.builder.MutableMethodImplementation
import org.jf.dexlib2.builder.instruction.BuilderInstruction10t
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x
import org.jf.dexlib2.builder.instruction.BuilderInstruction11n
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x
import org.jf.dexlib2.builder.instruction.BuilderInstruction12x
import org.jf.dexlib2.builder.instruction.BuilderInstruction23x
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c
import org.jf.dexlib2.builder.instruction.BuilderInstruction21s
import org.jf.dexlib2.builder.instruction.BuilderInstruction21t
import org.jf.dexlib2.builder.instruction.BuilderInstruction22b
import org.jf.dexlib2.builder.instruction.BuilderInstruction22c
import org.jf.dexlib2.builder.instruction.BuilderInstruction22t
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c
import org.jf.dexlib2.builder.instruction.BuilderInstruction3rc
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.Method
import org.jf.dexlib2.iface.instruction.FiveRegisterInstruction
import org.jf.dexlib2.iface.instruction.Instruction
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.instruction.RegisterRangeInstruction
import org.jf.dexlib2.iface.reference.FieldReference
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.immutable.ImmutableClassDef
import org.jf.dexlib2.immutable.ImmutableField
import org.jf.dexlib2.immutable.ImmutableMethod
import org.jf.dexlib2.immutable.ImmutableMethodParameter
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference
import org.jf.dexlib2.immutable.reference.ImmutableStringReference
import org.jf.dexlib2.immutable.reference.ImmutableTypeReference
import org.jf.dexlib2.writer.io.FileDataStore
import org.jf.dexlib2.writer.pool.DexPool
import java.io.File

/**
 * Runtime signature-check spoofing ("Spoof original signature" toggle).
 *
 * After re-signing, `PackageManager.getPackageInfo(...)` returns *our*
 * certificate, so apps that verify their own signing cert break. This
 * rewrites every app-dex call site of the PackageManager signature APIs
 * (`getPackageInfo` int/long/Flags overloads, `getPackageArchiveInfo`
 * int/long, `checkSignatures`) from `invoke-virtual` on the real
 * PackageManager to `invoke-static` on an injected helper class
 * ([HELPER_CLASS]) with the receiver as a plain first argument — a
 * same-size 35c/3rc instruction swap, so register allocation and branch
 * offsets do not move. The helper delegates to the real PackageManager,
 * then (only when the queried package is the app's own) replaces
 * `PackageInfo.signatures` and `SigningInfo.apkContentsSigners` /
 * `signingCertificateHistory` with a `Signature` built from the original
 * certificate DER captured before re-signing. `checkSignatures(self, self)`
 * short-circuits to `SIGNATURE_MATCH` (0) without touching the real PM.
 *
 * The helper is injected into the first dex that contains a rewritten
 * call site; other dexes in the same APK resolve it through the app
 * classloader, exactly like ordinary multidex references.
 */
object SignatureSpoofing {

    const val HELPER_CLASS = "Lcom/apkpatcher/sigspoof/SignatureSpoofer;"

    private const val PM_CLASS = "Landroid/content/pm/PackageManager;"
    private const val PACKAGE_INFO = "Landroid/content/pm/PackageInfo;"
    private const val SIGNATURE_ARRAY = "[Landroid/content/pm/Signature;"
    private const val OBJECT = "Ljava/lang/Object;"

    private data class Spec(
        val pmName: String,
        val pmParams: List<String>,
        val pmReturn: String,
        val helperName: String
    )

    private val SPECS = listOf(
        Spec("getPackageInfo", listOf("Ljava/lang/String;", "I"), PACKAGE_INFO, "getPackageInfo"),
        Spec("getPackageInfo", listOf("Ljava/lang/String;", "J"), PACKAGE_INFO, "getPackageInfoLong"),
        Spec(
            "getPackageInfo",
            listOf("Ljava/lang/String;", "Landroid/content/pm/PackageInfo\$Flags;"),
            PACKAGE_INFO,
            "getPackageInfoFlags"
        ),
        Spec(
            "getPackageArchiveInfo",
            listOf("Ljava/lang/String;", "I"),
            PACKAGE_INFO,
            "getPackageArchiveInfo"
        ),
        Spec(
            "getPackageArchiveInfo",
            listOf("Ljava/lang/String;", "J"),
            PACKAGE_INFO,
            "getPackageArchiveInfoLong"
        ),
        Spec(
            "checkSignatures",
            listOf("Ljava/lang/String;", "Ljava/lang/String;"),
            "I",
            "checkSignatures"
        ),
        Spec(
            "checkUidSignatures",
            listOf("I", "[Ljava/lang/String;"),
            "I",
            "checkUidSignatures"
        )
    )

    private fun specFor(ref: MethodReference): Spec? = SPECS.firstOrNull {
        it.pmName == ref.name &&
            it.pmReturn == ref.returnType.toString() &&
            it.pmParams == ref.parameterTypes.map { p -> p.toString() }
    }

    data class RewriteResult(
        val bytes: ByteArray,
        val sites: Int,
        val helperInjected: Boolean,
        val remainingSites: Int
    )

    /**
     * Rewrites [dex] call sites and (when [injectHelper] and this dex has
     * sites) injects the helper class. Returns null when nothing changed.
     * The output bytes are re-parsed and verified: [RewriteResult.remainingSites]
     * counts direct PackageManager signature-API invokes left outside the
     * helper (must be 0 for a clean rewrite).
     */
    fun rewriteDex(
        dex: DexBackedDexFile,
        targetPackage: String,
        certDerBase64: String,
        injectHelper: Boolean
    ): RewriteResult? {
        val pool = DexPool(dex.opcodes)
        var sites = 0
        var helperPresent = false
        for (cls in dex.classes) {
            if (cls.type == HELPER_CLASS) {
                helperPresent = true
                pool.internClass(cls)
                continue
            }
            val rebuilt = rewriteClass(cls)
            if (rebuilt != null) {
                sites += rebuilt.second
                pool.internClass(rebuilt.first)
            } else {
                pool.internClass(cls)
            }
        }
        var injected = false
        if (injectHelper && sites > 0 && !helperPresent) {
            pool.internClass(helperClass(targetPackage, certDerBase64))
            injected = true
        }
        if (sites == 0) return null

        val temp = File.createTempFile("sigspoof", ".dex")
        try {
            val store = FileDataStore(temp)
            try {
                pool.writeTo(store)
            } finally {
                store.close()
            }
            val bytes = temp.readBytes()
            val parsed = DexBackedDexFile(dex.opcodes, bytes)
            val remaining = countSites(parsed)
            return RewriteResult(bytes, sites, injected, remaining)
        } finally {
            temp.delete()
        }
    }

    /** Direct PM signature-API invokes remaining outside the helper class. */
    fun countSites(dex: org.jf.dexlib2.iface.DexFile): Int {
        var total = 0
        for (cls in dex.classes) {
            if (cls.type == HELPER_CLASS) continue
            for (method in cls.methods) {
                val impl = method.implementation ?: continue
                val instructions = try {
                    impl.instructions.toList()
                } catch (_: Throwable) {
                    continue
                }
                for (ins in instructions) {
                    if (replacementSpec(ins) != null) total++
                }
            }
        }
        return total
    }

    private fun replacementSpec(ins: Instruction): MethodReference? {
        if (ins.opcode != Opcode.INVOKE_VIRTUAL && ins.opcode != Opcode.INVOKE_INTERFACE) return null
        val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: return null
        if (ref.definingClass != PM_CLASS) return null
        return if (specFor(ref) != null) ref else null
    }

    private fun rewriteClass(cls: ClassDef): Pair<ClassDef, Int>? {
        var sites = 0
        val newMethods = ArrayList<Method>()
        for (method in cls.methods) {
            val impl = method.implementation
            if (impl == null) {
                newMethods.add(method)
                continue
            }
            val mutable = MutableMethodImplementation(impl)
            val instructions = impl.instructions.toList()
            var changed = false
            instructions.forEachIndexed { index, ins ->
                val replacement = replacementInstruction(ins)
                if (replacement != null) {
                    mutable.replaceInstruction(index, replacement)
                    changed = true
                    sites++
                }
            }
            if (!changed) {
                newMethods.add(method)
            } else {
                newMethods.add(
                    ImmutableMethod(
                        method.definingClass,
                        method.name,
                        method.parameters.map { ImmutableMethodParameter.of(it) },
                        method.returnType.toString(),
                        method.accessFlags,
                        method.annotations,
                        method.hiddenApiRestrictions,
                        mutable
                    )
                )
            }
        }
        if (sites == 0) return null
        val rebuilt = ImmutableClassDef(
            cls.type,
            cls.accessFlags,
            cls.superclass,
            cls.interfaces.toList(),
            cls.sourceFile,
            cls.annotations,
            cls.fields.toList(),
            newMethods
        )
        return rebuilt to sites
    }

    private fun replacementInstruction(ins: Instruction): org.jf.dexlib2.builder.BuilderInstruction? {
        val ref = replacementSpec(ins) ?: return null
        val spec = specFor(ref) ?: return null
        val helperRef = ImmutableMethodReference(
            HELPER_CLASS, spec.helperName, listOf(PM_CLASS) + spec.pmParams, spec.pmReturn
        )
        return when (ins) {
            is FiveRegisterInstruction -> {
                val regs = invokeArgRegisters(ins) ?: return null
                BuilderInstruction35c(
                    Opcode.INVOKE_STATIC, regs.size,
                    regs.getOrElse(0) { 0 }, regs.getOrElse(1) { 0 },
                    regs.getOrElse(2) { 0 }, regs.getOrElse(3) { 0 },
                    regs.getOrElse(4) { 0 },
                    helperRef
                )
            }
            is RegisterRangeInstruction -> BuilderInstruction3rc(
                Opcode.INVOKE_STATIC, ins.startRegister, ins.registerCount, helperRef
            )
            else -> null
        }
    }

    // ---------------------------------------------------------------------
    // Helper class generation
    // ---------------------------------------------------------------------

    private fun fieldRef(name: String, type: String): FieldReference =
        ImmutableFieldReference(HELPER_CLASS, name, type)

    private fun methodRef(
        definingClass: String,
        name: String,
        params: List<String>,
        ret: String
    ): MethodReference = ImmutableMethodReference(definingClass, name, params, ret)

    private fun helperMethod(
        name: String,
        params: List<String>,
        ret: String,
        access: Int,
        registerCount: Int,
        build: (MutableMethodImplementation) -> Unit
    ): ImmutableMethod {
        val impl = MutableMethodImplementation(registerCount)
        build(impl)
        return ImmutableMethod(
            HELPER_CLASS, name,
            params.map {
                ImmutableMethodParameter(
                    it, emptySet(), null
                )
            },
            ret, access, emptySet(), emptySet(), impl
        )
    }

    fun helperClass(targetPackage: String, certDerBase64: String): ImmutableClassDef {
        val targetField = fieldRef("TARGET_PACKAGE", "Ljava/lang/String;")
        val certField = fieldRef("CERT_B64", "Ljava/lang/String;")
        val derBytesRef = methodRef(HELPER_CLASS, "derBytes", emptyList(), "[B")
        val spoofRef = methodRef(HELPER_CLASS, "spoof", listOf(PACKAGE_INFO), "V")
        val equalsRef = methodRef("Ljava/lang/String;", "equals", listOf(OBJECT), "Z")
        val base64DecodeRef = methodRef(
            "Landroid/util/Base64;", "decode",
            listOf("Ljava/lang/String;", "I"), "[B"
        )

        fun pmRef(spec: Spec): MethodReference =
            methodRef(PM_CLASS, spec.pmName, spec.pmParams, spec.pmReturn)

        fun spec(name: String, helper: String): Spec =
            SPECS.first { it.pmName == name && it.helperName == helper }

        val clinit = helperMethod("<clinit>", emptyList(), "V", 0x8, 1) { impl ->
            impl.addInstruction(
                BuilderInstruction21c(
                    Opcode.CONST_STRING, 0, ImmutableStringReference(targetPackage)
                )
            )
            impl.addInstruction(BuilderInstruction21c(Opcode.SPUT_OBJECT, 0, targetField))
            impl.addInstruction(
                BuilderInstruction21c(
                    Opcode.CONST_STRING, 0, ImmutableStringReference(certDerBase64)
                )
            )
            impl.addInstruction(BuilderInstruction21c(Opcode.SPUT_OBJECT, 0, certField))
            impl.addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }

        val derBytes = helperMethod("derBytes", emptyList(), "[B", 0xA, 2) { impl ->
            impl.addInstruction(BuilderInstruction21c(Opcode.SGET_OBJECT, 0, certField))
            impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 0))
            impl.addInstruction(
                BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, base64DecodeRef)
            )
            impl.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
            impl.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        }

        val spoof = helperMethod("spoof", listOf(PACKAGE_INFO), "V", 0xA, 4) { impl ->
            // info @ v3. Labels: signing @4, done @16. Pad first so the
            // label indices exist, then replace NOPs in order.
            repeat(17) { impl.addInstruction(BuilderInstruction10x(Opcode.NOP)) }
            val signing: Label = impl.newLabelForIndex(4)
            val done: Label = impl.newLabelForIndex(16)
            val sdkInt = ImmutableFieldReference("Landroid/os/Build\$VERSION;", "SDK_INT", "I")
            val signatureType = ImmutableTypeReference("Landroid/content/pm/Signature;")
            val sigInitRef = methodRef(
                "Landroid/content/pm/Signature;", "<init>", listOf("[B"), "V"
            )
            val signaturesField = ImmutableFieldReference(
                PACKAGE_INFO, "signatures", SIGNATURE_ARRAY
            )
            val signingInfoField = ImmutableFieldReference(
                PACKAGE_INFO, "signingInfo", "Landroid/content/pm/SigningInfo;"
            )
            val signersField = ImmutableFieldReference(
                "Landroid/content/pm/SigningInfo;", "apkContentsSigners", SIGNATURE_ARRAY
            )
            val historyField = ImmutableFieldReference(
                "Landroid/content/pm/SigningInfo;", "signingCertificateHistory", SIGNATURE_ARRAY
            )
            impl.replaceInstruction(0, BuilderInstruction21c(Opcode.SGET, 0, sdkInt))
            impl.replaceInstruction(1, BuilderInstruction21s(Opcode.CONST_16, 1, 28))
            impl.replaceInstruction(2, BuilderInstruction22t(Opcode.IF_GE, 0, 1, signing))
            impl.replaceInstruction(3, BuilderInstruction10t(Opcode.GOTO, done))
            impl.replaceInstruction(4, BuilderInstruction21c(Opcode.NEW_INSTANCE, 0, signatureType))
            impl.replaceInstruction(5,
                BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, derBytesRef)
            )
            impl.replaceInstruction(6, BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1))
            impl.replaceInstruction(7,
                BuilderInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, sigInitRef)
            )
            impl.replaceInstruction(8, BuilderInstruction11n(Opcode.CONST_4, 1, 1))
            impl.replaceInstruction(9,
                BuilderInstruction35c(
                    Opcode.FILLED_NEW_ARRAY, 1, 0, 0, 0, 0, 0,
                    ImmutableTypeReference(SIGNATURE_ARRAY)
                )
            )
            impl.replaceInstruction(10, BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1))
            impl.replaceInstruction(11, BuilderInstruction22c(Opcode.IPUT_OBJECT, 1, 3, signaturesField))
            impl.replaceInstruction(12, BuilderInstruction22c(Opcode.IGET_OBJECT, 2, 3, signingInfoField))
            impl.replaceInstruction(13, BuilderInstruction21t(Opcode.IF_EQZ, 2, done))
            impl.replaceInstruction(14, BuilderInstruction22c(Opcode.IPUT_OBJECT, 1, 2, signersField))
            impl.replaceInstruction(15, BuilderInstruction22c(Opcode.IPUT_OBJECT, 1, 2, historyField))
            impl.replaceInstruction(16, BuilderInstruction10x(Opcode.RETURN_VOID))
        }

        // Shared shape for the getPackageInfo family: delegate, null-check,
        // name-equals-target check, spoof, return. registerCount and arg
        // registers vary per overload; `conditionOnResultPackage` switches
        // the equals operand from the name argument to info.packageName.
        fun packageInfoWrapper(
            spec: Spec,
            registerCount: Int,
            pmReg: Int,
            nameReg: Int,
            argRegs: List<Int>,
            conditionOnResultPackage: Boolean,
            returnIndex: Int
        ): ImmutableMethod = helperMethod(
            spec.helperName,
            listOf(PM_CLASS) + spec.pmParams,
            spec.pmReturn,
            0x9,
            registerCount
        ) { impl ->
            // Pad, label, then replace in order (see spoof()).
            repeat(returnIndex + 1) { impl.addInstruction(BuilderInstruction10x(Opcode.NOP)) }
            val ret: Label = impl.newLabelForIndex(returnIndex)
            val allRegs = listOf(pmReg, nameReg) + argRegs
            impl.replaceInstruction(
                0,
                BuilderInstruction35c(
                    Opcode.INVOKE_VIRTUAL, allRegs.size,
                    allRegs.getOrElse(0) { 0 }, allRegs.getOrElse(1) { 0 },
                    allRegs.getOrElse(2) { 0 }, allRegs.getOrElse(3) { 0 },
                    allRegs.getOrElse(4) { 0 },
                    pmRef(spec)
                )
            )
            impl.replaceInstruction(1, BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
            impl.replaceInstruction(2, BuilderInstruction21t(Opcode.IF_EQZ, 0, ret))
            val spoofIndex: Int
            if (conditionOnResultPackage) {
                // registerCount leaves v1/v2 free as scratch in this shape.
                val pkgNameField = ImmutableFieldReference(
                    PACKAGE_INFO, "packageName", "Ljava/lang/String;"
                )
                impl.replaceInstruction(3, BuilderInstruction22c(Opcode.IGET_OBJECT, 1, 0, pkgNameField))
                impl.replaceInstruction(4, BuilderInstruction21c(Opcode.SGET_OBJECT, 2, targetField))
                impl.replaceInstruction(
                    5,
                    BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 1, 0, 0, 0, equalsRef)
                )
                impl.replaceInstruction(6, BuilderInstruction11x(Opcode.MOVE_RESULT, 1))
                impl.replaceInstruction(7, BuilderInstruction21t(Opcode.IF_EQZ, 1, ret))
                spoofIndex = 8
            } else {
                impl.replaceInstruction(3, BuilderInstruction21c(Opcode.SGET_OBJECT, 1, targetField))
                impl.replaceInstruction(
                    4,
                    BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, nameReg, 0, 0, 0, equalsRef)
                )
                impl.replaceInstruction(5, BuilderInstruction11x(Opcode.MOVE_RESULT, 1))
                impl.replaceInstruction(6, BuilderInstruction21t(Opcode.IF_EQZ, 1, ret))
                spoofIndex = 7
            }
            impl.replaceInstruction(
                spoofIndex,
                BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, spoofRef)
            )
            impl.replaceInstruction(returnIndex, BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        }

        val checkSignatures = helperMethod(
            "checkSignatures",
            listOf(PM_CLASS, "Ljava/lang/String;", "Ljava/lang/String;"),
            "I",
            0x9,
            5
        ) { impl ->
            // pm @ v2, a @ v3, b @ v4. delegate @10. Pad, label, replace.
            repeat(13) { impl.addInstruction(BuilderInstruction10x(Opcode.NOP)) }
            val delegate: Label = impl.newLabelForIndex(10)
            impl.replaceInstruction(0, BuilderInstruction21c(Opcode.SGET_OBJECT, 0, targetField))
            impl.replaceInstruction(1,
                BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 3, 0, 0, 0, equalsRef)
            )
            impl.replaceInstruction(2, BuilderInstruction11x(Opcode.MOVE_RESULT, 0))
            impl.replaceInstruction(3, BuilderInstruction21t(Opcode.IF_EQZ, 0, delegate))
            impl.replaceInstruction(4, BuilderInstruction21c(Opcode.SGET_OBJECT, 0, targetField))
            impl.replaceInstruction(5,
                BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 4, 0, 0, 0, equalsRef)
            )
            impl.replaceInstruction(6, BuilderInstruction11x(Opcode.MOVE_RESULT, 0))
            impl.replaceInstruction(7, BuilderInstruction21t(Opcode.IF_EQZ, 0, delegate))
            impl.replaceInstruction(8, BuilderInstruction11n(Opcode.CONST_4, 0, 0))
            impl.replaceInstruction(9, BuilderInstruction11x(Opcode.RETURN, 0))
            impl.replaceInstruction(10,
                BuilderInstruction35c(
                    Opcode.INVOKE_VIRTUAL, 3, 2, 3, 4, 0, 0,
                    pmRef(spec("checkSignatures", "checkSignatures"))
                )
            )
            impl.replaceInstruction(11, BuilderInstruction11x(Opcode.MOVE_RESULT, 0))
            impl.replaceInstruction(12, BuilderInstruction11x(Opcode.RETURN, 0))
        }

        // checkUidSignatures(pm, uid, sigs): if any package of uid is our
        // target package, answer SIGNATURE_MATCH (0) directly (our real
        // signature differs after re-signing); otherwise delegate.
        // registerCount 8: pm @ v5, uid @ v6, sigs @ v7; scratch v0..v4
        // (pkgs, len, i, elem, cmp). Labels: match @13, delegate @15.
        val checkUidSignatures = helperMethod(
            "checkUidSignatures",
            listOf(PM_CLASS, "I", "[Ljava/lang/String;"),
            "I",
            0x9,
            8
        ) { impl ->
            repeat(18) { impl.addInstruction(BuilderInstruction10x(Opcode.NOP)) }
            val match: Label = impl.newLabelForIndex(13)
            val delegate: Label = impl.newLabelForIndex(15)
            val packagesForUidRef = methodRef(
                PM_CLASS, "getPackagesForUid", listOf("I"), "[Ljava/lang/String;"
            )
            impl.replaceInstruction(0,
                BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 6, 0, 0, 0, packagesForUidRef)
            )
            impl.replaceInstruction(1, BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
            impl.replaceInstruction(2, BuilderInstruction21t(Opcode.IF_EQZ, 0, delegate))
            impl.replaceInstruction(3, BuilderInstruction12x(Opcode.ARRAY_LENGTH, 1, 0))
            impl.replaceInstruction(4, BuilderInstruction11n(Opcode.CONST_4, 2, 0))
            impl.replaceInstruction(5, BuilderInstruction22t(Opcode.IF_GE, 2, 1, delegate))
            impl.replaceInstruction(6, BuilderInstruction23x(Opcode.AGET_OBJECT, 3, 0, 2))
            impl.replaceInstruction(7, BuilderInstruction21c(Opcode.SGET_OBJECT, 4, targetField))
            impl.replaceInstruction(8,
                BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 3, 0, 0, 0, equalsRef)
            )
            impl.replaceInstruction(9, BuilderInstruction11x(Opcode.MOVE_RESULT, 4))
            impl.replaceInstruction(10, BuilderInstruction21t(Opcode.IF_NEZ, 4, match))
            impl.replaceInstruction(11, BuilderInstruction22b(Opcode.ADD_INT_LIT8, 2, 2, 1))
            impl.replaceInstruction(12, BuilderInstruction10t(Opcode.GOTO, impl.newLabelForIndex(5)))
            impl.replaceInstruction(13, BuilderInstruction11n(Opcode.CONST_4, 4, 0))
            impl.replaceInstruction(14, BuilderInstruction11x(Opcode.RETURN, 4))
            impl.replaceInstruction(15,
                BuilderInstruction35c(
                    Opcode.INVOKE_VIRTUAL, 3, 5, 6, 7, 0, 0,
                    pmRef(spec("checkUidSignatures", "checkUidSignatures"))
                )
            )
            impl.replaceInstruction(16, BuilderInstruction11x(Opcode.MOVE_RESULT, 0))
            impl.replaceInstruction(17, BuilderInstruction11x(Opcode.RETURN, 0))
        }

        return ImmutableClassDef(
            HELPER_CLASS,
            0x11, // public final
            "Ljava/lang/Object;",
            emptyList(),
            null,
            emptySet(),
            listOf(
                ImmutableField(HELPER_CLASS, "TARGET_PACKAGE", "Ljava/lang/String;", 0x1A, null, emptySet(), emptySet()),
                ImmutableField(HELPER_CLASS, "CERT_B64", "Ljava/lang/String;", 0x1A, null, emptySet(), emptySet()),
                ImmutableField(HELPER_CLASS, "CERT_DER", "[B", 0x12, null, emptySet(), emptySet())
            ),
            listOf(
                clinit,
                derBytes,
                spoof,
                // (String,int): pm v2, name v3, flags v4; return @8
                packageInfoWrapper(
                    spec("getPackageInfo", "getPackageInfo"),
                    registerCount = 5, pmReg = 2, nameReg = 3,
                    argRegs = listOf(4), conditionOnResultPackage = false, returnIndex = 8
                ),
                // (String,long): pm v2, name v3, flags v4-v5; return @8
                packageInfoWrapper(
                    spec("getPackageInfo", "getPackageInfoLong"),
                    registerCount = 6, pmReg = 2, nameReg = 3,
                    argRegs = listOf(4, 5), conditionOnResultPackage = false, returnIndex = 8
                ),
                // (String,Flags): pm v2, name v3, flags v4; return @8
                packageInfoWrapper(
                    spec("getPackageInfo", "getPackageInfoFlags"),
                    registerCount = 5, pmReg = 2, nameReg = 3,
                    argRegs = listOf(4), conditionOnResultPackage = false, returnIndex = 8
                ),
                // archive (String,int): pm v3, name v4, flags v5; return @9
                packageInfoWrapper(
                    spec("getPackageArchiveInfo", "getPackageArchiveInfo"),
                    registerCount = 6, pmReg = 3, nameReg = 4,
                    argRegs = listOf(5), conditionOnResultPackage = true, returnIndex = 9
                ),
                // archive (String,long): pm v3, name v4, flags v5-v6; return @9
                packageInfoWrapper(
                    spec("getPackageArchiveInfo", "getPackageArchiveInfoLong"),
                    registerCount = 7, pmReg = 3, nameReg = 4,
                    argRegs = listOf(5, 6), conditionOnResultPackage = true, returnIndex = 9
                ),
                checkSignatures,
                checkUidSignatures
            )
        )
    }
}
