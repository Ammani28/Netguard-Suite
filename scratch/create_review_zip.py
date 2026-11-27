import os
import zipfile

PROJECT_ROOT = r"C:\Users\kotip\OneDrive\Documents\Desktop\NETGUARD"
OUTPUT_ZIP = os.path.join(PROJECT_ROOT, "NetGuard_Suite_Review.zip")

EXCLUDED_DIR_NAMES = {
    "node_modules",
    "dist",
    "build",
    "out",
    "__pycache__",
    ".pytest_cache",
    ".git",
    ".idea",
    ".vscode",
    ".backup_stage_ab",
    "venv",
    ".venv",
    "env",
    ".env",
}

EXCLUDED_FILE_NAMES = {
    "NetGuard_Suite_Review.zip",
    "Thumbs.db",
    ".DS_Store",
}

EXCLUDED_FILE_EXTENSIONS = {
    ".pyc",
    ".pyo",
    ".pyd",
    ".log",
    ".tmp",
    ".swp",
}

def should_exclude(rel_path: str, is_dir: bool = False) -> bool:
    parts = rel_path.replace("\\", "/").split("/")
    
    # Check directory components
    for part in parts:
        if part in EXCLUDED_DIR_NAMES:
            return True
        if part.startswith(".env"):
            return True
        if "secret" in part.lower() or "token" in part.lower() and not part.endswith(".jsx") and not part.endswith(".py"):
            return True

    # Check scratch folder
    if parts[0] == "scratch":
        return True

    if not is_dir:
        filename = parts[-1]
        if filename in EXCLUDED_FILE_NAMES:
            return True
        if filename.startswith(".env"):
            return True
        base, ext = os.path.splitext(filename)
        if ext.lower() in EXCLUDED_FILE_EXTENSIONS:
            return True
            
    return False

def create_zip():
    print(f"Creating review zip at: {OUTPUT_ZIP}")
    included_files = []
    
    with zipfile.ZipFile(OUTPUT_ZIP, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(PROJECT_ROOT):
            # Prune excluded directories in-place so os.walk doesn't descend into them
            dirs[:] = [d for d in dirs if not should_exclude(os.path.relpath(os.path.join(root, d), PROJECT_ROOT), is_dir=True)]
            
            for file in files:
                full_path = os.path.join(root, file)
                rel_path = os.path.relpath(full_path, PROJECT_ROOT)
                
                if should_exclude(rel_path, is_dir=False):
                    continue
                
                # Store in zip with forward slashes for clean Unix/Windows compatibility
                arcname = rel_path.replace("\\", "/")
                zf.write(full_path, arcname)
                included_files.append((arcname, os.path.getsize(full_path)))
                print(f"  + Added: {arcname}")

    print("\nSummary of Zip Archive:")
    print(f"Total files: {len(included_files)}")
    zip_size_bytes = os.path.getsize(OUTPUT_ZIP)
    print(f"Archive file size: {zip_size_bytes} bytes ({round(zip_size_bytes / 1024, 2)} KB)")

if __name__ == "__main__":
    create_zip()
