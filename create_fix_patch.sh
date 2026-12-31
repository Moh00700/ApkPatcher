#!/bin/bash
# Create ApkPatcher UI Design Update Fix Pack
# Run: bash create_fix_patch.sh

set -e

REPO_DIR="/root/projects/ApkPatcher"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
PATCH_FILE="${REPO_DIR}/apkpatch_ui_design_update_fix_${TIMESTAMP}.patch"

# Change to repository directory
cd "$REPO_DIR"

# Create backup of current state
BACKUP_DIR="${REPO_DIR}/backup_before_patch_${TIMESTAMP}"
mkdir -p "$BACKUP_DIR"
tar -czf "${BACKUP_DIR}.tar.gz" .git . "*.sh" "*.md" 2>/dev/null

# Show current git status
 echo "=== Current Git Status ==="
 git status --short | head -20

# Stage all changes
 echo "📝 Staging changes..."
 git add -A

# Create commit with descriptive message
git commit -m "feat: apply UI design update to mirror il2patch system"

# Generate patch between HEAD and HEAD~1 (the changes we just made)
git diff --patch HEAD~1 > "$PATCH_FILE"

if [[ -s "$PATCH_FILE" ]]; then
    echo "✅ Patch file created: $PATCH_FILE"
    echo "📊 Patch size: $(wc -l < "$PATCH_FILE") lines"
    echo "📁 File location: $PATCH_FILE"
    echo ""
    echo "🎯 You can now copy this file to your Termux device:"
    echo "   cp $PATCH_FILE ~/storage/downloads/apkpatcher-fix.patch"
    echo ""
    echo "📋 Or download via HTTP server:"
    echo "   curl -O $PATCH_FILE"
    echo ""
    echo "📋 Or share via file manager:"
    echo "   Open the file with your file browser and copy to Termux"
else
    echo "❌ Failed to create patch"
    exit 1
fi

# Create a symbolic link for easy access
ln -sf "$PATCH_FILE" "${REPO_DIR}/latest_fix_pack.patch"

# Show patch preview
 echo ""
 echo "=== Patch Preview (first 50 lines) ==="
 head -50 "$PATCH_FILE"

 echo ""
 echo "✨ Fix pack creation completed successfully!"
 echo "💡 Run './apply_ui_update.sh' in Termux to apply the patch"