#!/bin/bash
# ApkPatcher UI Design Update - Termux Script
# Usage: ./apply_ui_updates.sh [path-to-fix-pack]

set -e

# Configuration
REPO_OWNER="Moh00700"
REPO_NAME="ApkPatcher"
REMOTE_BRANCH="main"

# Color output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

# Function to show help
show_help() {
    cat << EOF
=== ApkPatcher UI Design Update Script ===

Usage: $0 [fix-pack-path]

This script applies the ApkPatcher UI design updates that mirror
il2patch's design system, including:

- New color palettes and themes
- Modern icon set
- Updated UI components with password toggles
- Clickable preference rows
- About card with version pill
- Trimmed text content
- Modern navigation design

Arguments:
  fix-pack-path    Path to the fix pack patch file
                  Default: ~/storage/downloads/apkpatcher-fix.patch

Examples:
  ./apply_ui_updates.sh
  ./apply_ui_updates.sh /sdcard/fixes/apkpatcher-fix.patch

Features:
  - Pulls latest changes from GitHub
  - Applies the fix pack with proper whitespace handling
  - Commits changes with descriptive message
  - Pushes to remote repository
  - Creates backup before applying

Requirements:
  - Git configured with proper credentials
  - Network connectivity to GitHub
  - Write access to the repository

EOF
}

# Function to check git configuration
check_git_config() {
    echo -e "${YELLOW}🔍 Checking git configuration...${NC}"
    
    if ! git config user.name >/devdev/null 2>&1; then
        echo -e "${YELLOW}⚠️  User name not configured. Using default 'openhands'...${NC}"
        git config user.name "openhands"
    fi
    
    if ! git config user.email >/dev/null 2>&1; then
        echo -e "${YELLOW}⚠️  User email not configured. Using default 'openhands@all-hands.dev'...${NC}"
        git config user.email "openhands@all-hands.dev"
    fi
    
    if ! git remote get-url origin >/dev/null 2>&1; then
        echo -e "${YELLOW}⚠️  No remote repository configured.${NC}"
        echo -e "${YELLOW}🔧 Please configure remote origin (git remote add origin https://github.com/$REPO_OWNER/$REPO_NAME.git)${NC}"
        read -p "Do you want to continue without remote push? (y/n): " -n 1 -r
        echo
        if [[ ! $REPLY =~ ^[Yy]$ ]]; then
            echo -e "${RED}❌ Operation cancelled. Remote repository required.${NC}"
            exit 1
        fi
    fi
}

# Function to create backup
create_backup() {
    local backup_dir="backup_$(date +%Y%m%d_%H%M%S)"
    echo -e "${YELLOW}🔒 Creating backup: $backup_dir${NC}"
    
    if git status --porcelain | grep -q "^M"; then
        echo -e "${YELLOW}📋 Modified files detected. Creating detailed backup...${NC}"
        git diff --name-only > "$backup_dir/changes.txt"
    fi
    
    tar -czf "${backup_dir}.tar.gz" -C "$(pwd)" .git . "*.sh" "*.md" "*.json" "*.xml" "*.kt" 2>/dev/null
    echo -e "${GREEN}✅ Backup created: ${backup_dir}.tar.gz${NC}"
}

# Function to apply fix pack
apply_fix_pack() {
    local fix_pack_path="${1:-$HOME/storage/downloads/apkpatcher-fix.patch}"
    
    echo -e "${YELLOW}📦 Applying fix pack: $fix_pack_path${NC}"
    
    if [[ ! -f "$fix_pack_path" ]]; then
        echo -e "${RED}❌ Fix pack not found: $fix_pack_path${NC}"
        echo -e "${YELLOW}💡 Expected location: ~/storage/downloads/apkpatcher-fix.patch${NC}"
        echo -e "${YELLOW}💡 Or specify full path: ./apply_ui_updates.sh /path/to/fixed-pack.patch${NC}"
        exit 1
    fi
    
    # Check if patch file is empty
    if [[ ! -s "$fix_pack_path" ]]; then
        echo -e "${RED}❌ Fix pack is empty: $fix_pack_path${NC}"
        exit 1
    fi
    
    # Create backup before applying
    create_backup
    
    # Apply patch with whitespace handling
    echo -e "${YELLOW}🔧 Applying patch with whitespace handling...${NC}"
    if git apply --whitespace=nowarn "$fix_pack_path"; then
        echo -e "${GREEN}✅ Patch applied successfully${NC}"
    else
        echo -e "${RED}❌ Failed to apply patch${NC}"
        echo -e "${YELLOW}💡 Try resolving conflicts manually or check patch format${NC}"
        exit 1
    fi
}

# Function to commit changes
commit_changes() {
    echo -e "${YELLOW}📝 Committing changes...${NC}"
    
    # Check if there are changes to commit
    if ! git diff --cached --quiet; then
        echo -e "${YELLOW}📋 Staging changes...${NC}"
        git add -A
    fi
    
    local commit_msg="feat: apply UI design update to mirror il2patch system"
    
    # Check for staged changes
    if git diff --cached --quiet; then
        echo -e "${YELLOW}ℹ️  No changes to commit${NC}"
        return 0
    fi
    
    echo -e "${YELLOW}💾 Committing with message: $commit_msg${NC}"
    git commit -m "$commit_msg"
    echo -e "${GREEN}✅ Changes committed${NC}"
}

# Function to push changes
push_changes() {
    # Only push if remote is configured
    if ! git remote get-url origin >/dev/null 2>&1; then
        echo -e "${YELLOW}⚠️  No remote repository configured. Skipping push.${NC}"
        return 0
    fi
    
    echo -e "${YELLOW}🚀 Pushing changes to remote...${NC}"
    
    # Check if we have permission to push
    if ! git config user.name >/dev/null 2>&1; then
        echo -e "${YELLOW}⚠️  Git user not configured. Skipping push.${NC}"
        return 0
    fi
    
    # Try to push
    if git push origin "$REMOTE_BRANCH"; then
        echo -e "${GREEN}✅ Changes pushed to remote${NC}"
    else
        echo -e "${YELLOW}⚠️  Push failed (possibly protected branch or authentication issue)${NC}"
        echo -e "${YELLOW}💡 Changes committed locally but not pushed to remote${NC}"
    fi
}

# Function to show status
show_status() {
    echo -e "${BLUE}=== ApkPatcher Update Status ===${NC}"
    
    if ! git rev-parse --git-dir >/dev/null 2>&1; then
        echo -e "${RED}❌ Not a git repository${NC}"
        return
    fi
    
    echo -e "${YELLOW}📂 Repository: $(pwd)${NC}"
    
    local current_branch=$(git branch --show-current 2>/dev/null || echo "unknown")
    echo -e "${YELLOW}🌿 Current branch: $current_branch${NC}"
    
    local commit_count=$(git rev-list --count HEAD 2>/dev/null || echo "0")
    echo -e "${YELLOW}📝 Total commits: $commit_count${NC}"
    
    local modified=$(git status --porcelain | grep -c "^M" 2>/dev/null || echo "0")
    local added=$(git status --porcelain | grep -c "^A" 2>/dev/null || echo "0")
    local untracked=$(git status --porcelain | grep -c "^??" 2>/dev/null || echo "0")
    
    echo -e "${YELLOW}📋 Working directory status:${NC}"
    echo -e "${YELLOW}   Modified: $modified${NC}"
    echo -e "${YELLOW}   Added: $added${NC}"
    echo -e "${YELLOW}   Untracked: $untracked${NC}"
    
    if [[ $modified -gt 0 ]] || [[ $added -gt 0 ]] || [[ $untracked -gt 0 ]]; then
        echo -e "${YELLOW}⚠️  You have uncommitted changes${NC}"
    else
        echo -e "${GREEN}✅ Working directory clean${NC}"
    fi
}

# Main script logic
case "${1:-}" in
    "help"|"-h"|"--help")
        show_help
        ;;
    "status")
        show_status
        ;;
    "")
        # Default: apply fix pack and commit
        echo -e "${BLUE}=== ApkPatcher UI Design Update ===${NC}"
        echo -e "${YELLOW}This script applies the latest UI design updates.${NC}"
        echo
        
        # Check git configuration
        check_git_config
        
        # Pull latest changes from GitHub
        echo -e "${YELLOW}⬇️  Pulling latest changes from GitHub...${NC}"
        if git pull origin "$REMOTE_BRANCH"; then
            echo -e "${GREEN}✅ Pull successful${NC}"
        else
            echo -e "${YELLOW}⚠️  Pull failed or no changes to pull${NC}"
        fi
        
        # Apply fix pack
        apply_fix_pack "$1"
        
        # Commit changes
        commit_changes
        
        # Push changes
        push_changes
        
        echo -e "${GREEN}🎉 ApkPatcher UI design update completed successfully!${NC}"
        echo -e "${YELLOW}ℹ️  Run './apply_ui_updates.sh status' to check current state${NC}"
        ;;
    *)
        echo -e "${RED}❌ Unknown option: $1${NC}"
        echo -e "${YELLOW}Use './apply_ui_updates.sh help' for usage information${NC}"
        exit 1
        ;;
esac

# Show completion message
echo -e "${GREEN}✨ Script completed! ✨${NC}"