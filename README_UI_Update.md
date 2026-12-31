# ApkPatcher UI Design Update - HTTP Server Method

This document explains how to apply the ApkPatcher UI design updates that mirror il2patch's design system using an HTTP server method.

## Overview

The UI design update includes:
- **Theme.kt**: New color palettes, fonts, and design tokens from il2patch
- **UiIcons.kt**: New icon set (ListCheckIcon, BookmarkIcon, TrashIcon, etc.)
- **AppDialogs.kt**: Updated with password toggles, clickable rows, about card
- **strings.xml**: Trimmed subtitles and new strings added
- **BottomNav.kt**: Il2patch-style floating pill bar
- **Other files**: Text field opacity fixes, disabled button colors, etc.

## Quick Start

### Step 1: Make the Update Script Executable

```bash
# In the ApkPatcher directory:
chmod +x apply_ui_update.sh
chmod +x start_http_server.sh
```

### Step 2: Start the HTTP Server (Separate Terminal)

Run this command in one terminal window (Termux or regular bash):

```bash
# Navigate to the ApkPatcher directory
cd /root/projects/ApkPatcher

# Start the HTTP server (this runs in background)
bash start_http_server.sh
```

The server will:
- Run on `http://localhost:8080/`
- Serve the latest UI update tarball
- Create backups before applying changes
- Handle git operations and pushes

### Step 3: Download and Apply the Update (Current Terminal)

In your current terminal, run:

```bash
# Navigate to the ApkPatcher directory
cd /root/projects/ApkPatcher

# Download and apply the update
./apply_ui_update.sh
```

This will:
- Check if the server is running
- Download the latest update tarball
- Create a backup of your current repository
- Apply all UI design changes
- Commit and push to remote (if configured)

### Step 4: Verify the Update

After the update completes, check:

```bash
# Check git status
git status

# View the changes
git diff --name-only

# Check if working with updated files
ls -la app/src/main/java/com/apkpatcher/ui/*.kt | grep -E "(Theme|UiIcons|AppDialogs)"
```

## Alternative: Check Update Availability

Before applying the update, you can check if one is available:

```bash
# In the ApkPatcher directory
cd /root/projects/ApkPatcher

# Check for update
./apply_ui_update.sh check
```

## Server Status and Logs

### Check if Server is Running

```bash
# Check if server is responding
curl -I http://localhost:8080/

# Check server logs (if running in background)
# You can check the process with:
ps aux | grep "python3 -m http.server 8080"
```

### Stop the Server

Press Ctrl+C in the terminal where `start_http_server.sh` is running to stop the server.

## Manual Update Alternative

If you prefer a manual approach, you can create the update tarball and download it directly:

```bash
# Create the update tarball (with timestamp)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
tar -czf apkpatch_ui_design_update_${TIMESTAMP}.tar.gz .

# Share this tarball or upload to your own server
# Then download and extract:

curl -O http://your-server.com/apkpatch_ui_design_update.tar.gz
tar -xzf apkpatch_ui_design_update.tar.gz

# Apply the changes
git add .
git commit -m "feat: apply UI design update"
git push origin main
```

## What Gets Updated

The following files will be updated:

### Core Files
- `app/src/main/java/com/apkpatcher/ui/Theme.kt` - Complete theme system
- `app/src/main/java/com/apkpatcher/ui/UiIcons.kt` - New icon set
- `app/src/main/java/com/apkpatcher/ui/AppDialogs.kt` - UI components and dialogs

### Configuration Files
- `app/src/main/res/values/strings.xml` - Updated strings and new additions

### Supporting Files
- `app/src/main/java/com/apkpatcher/ui/BottomNav.kt` - Navigation styling
- `app/src/main/java/com/apkpatcher/ui/StartTab.kt` - Icon replacements
- `app/src/main/java/com/apkpatcher/ui/PatchTab.kt` - Text field fixes
- `app/src/main/java/com/apkpatcher/ui/ScanTab.kt` - Text field fixes

## Key Features Updated

1. **Color Palettes**: 12+ new palettes (Glass, Frost, Midnight, Ocean, etc.)
2. **Fonts**: SpaceGrotesk for headings, Manrope for body text
3. **Icons**: New icon set (ListCheckIcon, BookmarkIcon, TrashIcon, etc.)
4. **Buttons**: Disabled button colors, hover states
5. **Text Fields**: Opacity fixes, password visibility toggles
6. **Navigation**: Floating pill-style bottom nav
7. **Settings**: Clickable preference rows, improved layout
8. **Dialogs**: Modern dialog styling, better accessibility

## Troubleshooting

### Server Won't Start

```bash
# Check if port 8080 is available
netstat -tlnp | grep :8080

# Try a different port
# Edit start_http_server.sh and change SERVER_PORT=8080 to SERVER_PORT=8081
```

### Download Fails

```bash
# Check server status
curl -v http://localhost:8080/

# Make sure the update file exists
# Check server directory for: apkpatch_ui_design_update_latest.tar.gz
```

### Git Operations Fail

```bash
# Check git configuration
git config --list

# Ensure you have proper remote URL
git remote -v

# Check if there are any merge conflicts
# If so, resolve them manually and then:
git add .
git commit -m "resolve merge conflicts"
```

## Security Considerations

1. **Backup First**: The update script creates backups before applying changes
2. **Git Authentication**: Ensure your git credentials are configured
3. **Server Access**: The HTTP server runs locally, not publicly accessible
4. **Version Control**: All changes are committed to git

## Support

If you encounter issues:
1. Check the server logs
2. Verify the update file exists on the server
3. Ensure you have the latest version of the scripts
4. Check the repository status with `git status`

## Files in This Repository

- `apply_ui_update.sh` - Main script to download and apply updates
- `start_http_server.sh` - Script to start the HTTP server
- `README_UI_Update.md` - This documentation
- `apkpatch_ui_design_update_*.tar.gz` - Update tarballs (created when needed)
- `backup_*.tar.gz` - Repository backups (created before updates)

## Next Steps

1. **Start the HTTP server** in a separate terminal
2. **Download and apply** the update
3. **Test the application** to ensure everything works correctly
4. **Commit the changes** if everything is working
5. **Push to remote** if you want to share with others

This method provides a robust way to apply UI design updates while maintaining backups and version control.