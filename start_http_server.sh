#!/bin/bash
# HTTP Server Script to Serve ApkPatcher UI Design Updates
# Usage: 
#   bash start_http_server.sh          # Start server
#   bash start_http_server.sh download # Download and apply update

set -e

SERVER_PORT=8080
DOWNLOAD_PATH="apkpatch_ui_design_update_latest.tar.gz"
BACKUP_DIR="ApkPatcher_Backup_$(date +%Y%m%d_%H%M%S)"
REPO_DIR="/root/projects/ApkPatcher"

# Color output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}=== ApkPatcher UI Design Update HTTP Server ===${NC}"
echo -e "${YELLOW}Server will run on: http://localhost:${SERVER_PORT}/${NC}"
echo -e "${YELLOW}Backup will be created at: $BACKUP_DIR${NC}"

# Change to repo directory
cd "$REPO_DIR"

# Create backup function
create_backup() {
    echo -e "${YELLOW}Creating backup of current repository...${NC}"
    mkdir -p "$BACKUP_DIR"
    tar -czf "${BACKUP_DIR}.tar.gz" .git . -X .gitignore
    echo -e "${GREEN}✅ Backup created: ${BACKUP_DIR}.tar.gz${NC}"
}

# Download and apply update function
download_and_apply() {
    local download_url="http://localhost:${SERVER_PORT}/$DOWNLOAD_PATH"
    local temp_dir="temp_update_$(date +%Y%m%d_%H%M%S)"
    
    echo -e "${YELLOW}Downloading update from: $download_url${NC}"
    
    # Create backup before applying
    create_backup
    
    # Download the update
    if curl -L -o "$DOWNLOAD_PATH" "$download_url"; then
        echo -e "${GREEN}✅ Update downloaded: $DOWNLOAD_PATH${NC}"
        
        # Extract the update
        mkdir -p "$temp_dir"
        tar -xzf "$DOWNLOAD_PATH" -C "$temp_dir"
        
        echo -e "${YELLOW}Extracted update to: $temp_dir${NC}"
        
        # Apply changes to current repository
        echo -e "${YELLOW}Applying UI design updates...${NC}"
        
        # Remove current files and replace with updated ones
        for item in "$temp_dir"/*; do
            if [[ -d "$item" ]]; then
                dest="${item#/root/projects/ApkPatcher/}"
                if [[ -e "$dest" ]]; then
                    rm -rf "$dest"
                fi
                cp -r "$item" "$dest"
            elif [[ "$item" != "$temp_dir" ]]; then
                dest="${item#/root/projects/ApkPatcher/}"
                if [[ -e "$dest" ]]; then
                    rm -f "$dest"
                fi
                cp "$item" "$dest"
            fi
        done
        
        # Commit the changes
        echo -e "${YELLOW}Committing changes...${NC}"
        git add .
        git commit -m "feat: apply UI design update from HTTP server download"
        
        # Push to remote (if configured)
        if git remote get-url origin >/dev/null 2>&1; then
            echo -e "${YELLOW}Push to remote repository...${NC}"
            git push origin main
        fi
        
        echo -e "${GREEN}✅ UI design update applied successfully!${NC}"
        
        # Cleanup
        rm -f "$DOWNLOAD_PATH"
        rm -rf "$temp_dir"
        
    else
        echo -e "${RED}❌ Failed to download update${NC}"
        return 1
    fi
}

# Start HTTP server
start_server() {
    echo -e "${BLUE}=== Starting HTTP Server ===${NC}"
    echo -e "${YELLOW}Server starting on port ${SERVER_PORT}${NC}"
    
    # Create symbolic link for easy access
    ln -sf "$(pwd)/$DOWNLOAD_PATH" "./latest_update.tar.gz"
    
    # Start Python HTTP server
    python3 -m http.server "$SERVER_PORT" --bind 0.0.0.0 &
    SERVER_PID=$!
    
    echo -e "${GREEN}✅ HTTP server started with PID: $SERVER_PID${NC}"
    echo -e "${YELLOW}Server is now running on: http://localhost:${SERVER_PORT}/${NC}"
    echo -e "${YELLOW}Download URL: http://localhost:${SERVER_PORT}/$DOWNLOAD_PATH${NC}"
    echo -e "${YELLOW}You can access the update directly in browser${NC}"
    
    # Wait for server to start
    sleep 2
    
    # Show server status
    echo -e "${BLUE}=== Server Status ===${NC}"
    echo -e "${YELLOW}Server PID: $SERVER_PID${NC}"
    echo -e "${YELLOW}Server files in repo directory:${NC}"
    ls -la "$REPO_DIR" | grep -E "(update|tar\.gz|backup)" || echo "No update files found yet"
    
    # Trap to kill server on exit
    trap "echo -e '\n${YELLOW}Stopping HTTP server...${NC}'; kill $SERVER_PID; exit" INT TERM
    
    # Wait for server to be stopped
    wait $SERVER_PID
}

# Show menu
if [[ "$1" == "download" ]]; then
    download_and_apply
else
    start_server
fi