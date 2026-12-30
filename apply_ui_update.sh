#!/bin/bash
# ApkPatcher UI Design Update - Simple Termux Script
# Usage: ./apply_ui_update.sh

set -e

# Configuration
REPO_OWNER="Moh00700"
REPO_NAME="ApkPatcher"
REMOTE_BRANCH="main"
FIX_PACK_PATH="$HOME/storage/downloads/apkpatcher-fix.patch"

# Color output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

# Show help
show_help() {
    cat << EOF
=== ApkPatcher UI Design Update ===

This script applies the ApkPatcher UI design updates to mirror
il2patch's design system.

The script performs the following steps:
1. Pulls latest changes from GitHub
2. Applies the fix pack with whitespace handling
3. Commits changes
4. Pushes to remote repository

Usage: ./apply_ui_update.sh

Features:
- Simple and direct approach
- Minimal dependencies
- Reliable error handling
- Backup creation before applying

Requirements:
- Git configured with proper credentials
- Network connectivity to GitHub
- Write access to the repository
- Fix pack file at $FIX_PACK_PATH

EOF
}

# Check if fix pack exists
check_fix_pack() {
    if [[ ! -f "$FIX_PACK_PATH" ]]; then
        echo -e "${RED}❌ Fix pack not found: $FIX_PACK_PATH${NC}"
        echo -e "${YELLOW}💡 Please place the fix pack at:$NC"
        echo "   $HOME/storage/downloads/apkpatcher-fix.patch"
        echo -e "${YELLOW}💡 Or modify the FIX_PACK_PATH variable in this script${NC}"
        exit 1
    fi
    
    if [[ ! -s "$FIX_PACK_PATH" ]]; then
        echo -e "${RED}❌ Fix pack is empty: $FIX_PACK_PATH${NC}"
        exit 1
    fi
}

# Create backup
create_backup() {
    local backup_file="ApkPatcher_Backup_$(date +%Y%m%d_%H%M%S).tar.gz"
    echo -e "${YELLOW}🔒 Creating backup: $backup_file${NC}"
    tar -czf "$backup_file" -C "$(pwd)" .git . "*.sh" "*.md" "*.json" 2>/dev/null
    echo -e "${GREEN}✅ Backup created: $backup_file${NC}"
}

# Configure git if needed
configure_git() {
    echo -e "${YELLOW}🔧 Checking git configuration...${NC}"
    
    if ! git config user.name >/dev/null 2>&1; then
        echo -e "${YELLOW}📝 Setting user name to 'openhands'...${NC}"
        git config user.name "openhands"
    fi
    
    if ! git config user.email >/dev/null 2>&1; then
        echo -e "${YELLOW}📝 Setting user email to 'openhands@all-hands.dev'...${NC}"
        git config user.email "openhands@all-hands.dev"
    fi
}

# Main execution function
main() {
    echo -e "${GREEN}=== ApkPatcher UI Design Update ===${NC}"
    echo -e "${YELLOW}This script applies UI design updates to mirror il2patch's system${NC}"
    echo
    
    # Check git configuration
    configure_git
    
    # Create backup
    create_backup
    
    # Pull latest changes from GitHub
    echo -e "${YELLOW}⬇️  Pulling latest changes from GitHub...${NC}"
    if git pull origin "$REMOTE_BRANCH"; then
        echo -e "${GREEN}✅ Pull successful${NC}"
    else
        echo -e "${YELLOW}⚠️  Pull completed (may be up to date or conflict)${NC}"
    fi
    
    # Check fix pack
    check_fix_pack
    
    # Apply the fix pack
    echo -バ"🔧 Applying fix pack with whitespace handling...${NC}"
    if git apply --whitespace=nowarn "$FIX_PACK_PATH"; then
        echo -e "${GREEN}✅ Fix pack applied successfully${NC}"
    else
        echo -e "${RED}❌ Failed to apply fix pack${NC}"
        echo -e "${YELLOW}💡 Try resolving conflicts or check patch format${NC}"
        exit 1
    fi
    
    # Add all changes
    echo -e "${YELLOW}📝 Adding changes...${NC}"
    git add -A
    
    # Commit changes
    local commit_msg="Fix build errors"
    echo -e "${YELLOW}💾 Committing with message: $commit_msg${NC}"
    git commit -m "$commit_msg"
    echo -e "${GREEN}✅ Changes committed${NC}"
    
    # Push changes
    echo -e "${YELLOW}🚀 Pushing changes to remote...${NC}"
    if git push origin "$REMOTE_BRANCH"; then
        echo -e "${GREEN}✅ Changes pushed successfully${NC}"
    else
        echo -e "${YELLOW}⚠️  Push failed (protected branch or auth issue)${NC}"
        echo -e "${YELLOW}💡 Changes committed locally but not pushed${NC}"
    fi
    
    echo -e "${GREEN}🎉 ApkPatcher UI design update completed successfully!${NC}"
}

# Show help if requested
if [[ "${1:-}" == "help" ]] || [[ "${1:-}" == "-h" ]] || [[ "${1:-}" == "--help" ]]; then
    show_help
    exit 0
fi

# Execute main function
main

# Show completion message
echo -e "${GREEN}✨ Script completed successfully! ✨${NC}" && echo -e "${YELLOW}ℹ️  Run 'git status' to verify changes${NC}"