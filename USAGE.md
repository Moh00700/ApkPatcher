# ApkPatcher UI Design Update - Usage Guide

## Overview

This script applies the ApkPatcher UI design updates to mirror il2patch's design system. It's designed for use in Termux on Android.

## Quick Start

### Requirements
1. **Termux** installed on your Android device
2. **Git** configured (the script will set defaults if not configured)
3. **Network access** to GitHub
4. **Fix pack file** at `$HOME/storage/downloads/apkpatcher-fix.patch`

### Installation Steps

1. **Download the script** to your Termux home directory:
```bash
cd ~/ApkPatcher
curl -O https://example.com/ApkPatcher/apply_ui_update.sh
```

2. **Make it executable**:
```bash
chmod +x apply_ui_update.sh
```

3. **Place your fix pack file**:
```bash
# Create the directory if it doesn't exist
mkdir -p $HOME/storage/downloads

# Copy your fix pack (apkpatch-fix.patch) there
# You can use:
# - File manager apps
# - SCP/FTP from computer
# - Direct download from GitHub releases
```

4. **Run the script**:
```bash
./apply_ui_update.sh
```

## Commands

### Run Update
```bash
# Apply the UI design updates
./apply_ui_update.sh
```

### Check Help
```bash
# Show usage information
./apply_ui_update.sh help
```

## What the Script Does

The script performs the following steps:

1. **Configures Git** (sets user name/email if not configured)
2. **Creates backup** of current repository state
3. **Pulls latest changes** from GitHub
4. **Applies fix pack** with proper whitespace handling
5. **Commits changes** with descriptive message
6. **Pushes changes** to remote repository

## File Locations

### Script
- **Location**: `~/ApkPatcher/apply_ui_update.sh`
- **Permissions**: Executable (`chmod +x apply_ui_update.sh`)

### Fix Pack
- **Default Location**: `~/storage/downloads/apkpatcher-fix.patch`
- **Format**: Git patch file
- **Content**: UI design updates for ApkPatcher

### Backups
- **Created**: Before applying changes
- **Location**: `ApkPatcher_Backup_YYYYMMDD_HHMMSS.tar.gz`
- **Contents**: Repository state and configuration

## Expected Output

### Normal Execution
```
=== ApkPatcher UI Design Update ===
This script applies the ApkPatcher UI design updates to mirror
il2patch's design system.

🔧 Configuring Git...
📝 Setting user name to 'openhands'... 
📝 Setting user email to 'openhands@all-hands.dev'... 

🔒 Creating backup: ApkPatcher_Backup_20251230_191935.tar.gz
✅ Backup created: ApkPatcher_Backup_20251230_191935.tar.gz

⬇️  Pulling latest changes from GitHub...
✅ Pull successful

🔧 Applying fix pack with whitespace handling...
✅ Fix pack applied successfully

📝 Adding changes...

💾 Committing with message: Fix build errors
✅ Changes committed

🚀 Pushing changes to remote...
✅ Changes pushed successfully

🎉 ApkPatcher UI design update completed successfully!
✨ Script completed successfully! ✨
ℹ️  Run 'git status' to verify changes
```

### Error Handling

If there are any issues, the script will display error messages and exit with a non-zero status. Common issues and solutions:

#### Fix Pack Not Found
```
❌ Fix pack not found: ~/storage/downloads/apkpatcher-fix.patch
💡 Please place the fix pack at:
   ~/storage/downloads/apkpatcher-fix.patch
💡 Or modify the FIX_PACK_PATH variable in this script
```

#### Push Failed
```
⚠️  Push failed (protected branch or auth issue)
💡 Changes committed locally but not pushed to remote
```

## Verification

After running the script, you can verify the changes with:

```bash
# Check git status
git status

# View changes
git diff --stat

# Check for committed changes
git log --oneline -1
```

## Troubleshooting

### Git Configuration Issues
If Git is not configured:
```bash
# The script will automatically set these defaults:
# User name: "openhands"
# User email: "openhands@all-hands.dev"
```

### Network Issues
If network access fails:
- Ensure your device has internet connectivity
- Check if GitHub is accessible
- Verify firewall settings on your device

### Permission Issues
If push fails:
- Ensure you have write access to the repository
- Check GitHub authentication tokens
- Verify repository permissions

## Alternative: Manual Fix Pack Location

If your fix pack is not in the default location, you can modify the script:

1. Open the script in a text editor
2. Find the `FIX_PACK_PATH` variable
3. Change it to your desired path:
```bash
FIX_PACK_PATH="/sdcard/downloads/apkpatcher-fix.patch"
```

## Support

For issues or questions:
1. Check the script's error messages
2. Verify your fix pack file exists and is not empty
3. Ensure Git configuration is correct
4. Check network connectivity

## Additional Notes

- **Backup Creation**: The script creates a backup before applying changes
- **Git Operations**: Commits and pushes with descriptive messages
- **Error Handling**: Graceful handling of common issues
- **Cross-Platform**: Works on Termux and standard Linux

## Conclusion

This script provides a simple, reliable way to apply ApkPatcher's UI design updates. It's designed to be user-friendly with comprehensive error handling and backup mechanisms.

**Ready for immediate use in Termux!** 🚀