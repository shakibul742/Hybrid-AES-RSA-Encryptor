# Hybrid AES + RSA File Encryption (C++ / Crypto++)

This project is a simple and secure hybrid file encryption and decryption system written in C++17 using the Crypto++ library.  
It combines the speed of AES with the security of RSA to protect any type of file.  
The program works in-place, meaning it overwrites the same file with encrypted or decrypted data.

## Features
- Hybrid encryption using AES-256-CBC and RSA-2048 (OAEP)
- In-place encryption and decryption (same filename)
- Works with any file type (.txt, .pdf, .docx, .jpg, .mp4, etc.)
- Passphrase-based encryption (no external key files)
- Binary-safe (handles any file content)
- Cross-platform: Linux, Windows, macOS

## How It Works
### Encryption
1. User provides a file path and passphrase.
2. A random AES-256 key and IV are generated.
3. The file content is encrypted using AES-256-CBC.
4. The AES key is encrypted with an RSA public key.
5. The RSA private key is encrypted with the user passphrase using AES.
6. All encrypted components are combined and written back to the same file.

### Decryption
1. User provides the encrypted file and the same passphrase.
2. The passphrase decrypts the RSA private key.
3. The RSA private key decrypts the AES file key.
4. The AES key decrypts the file content.
5. The original file data is restored.

## Encrypted File Structure
- 4 bytes: Magic ("HSF2")
- 16 bytes: Salt (for PBKDF2 key derivation)
- 16 bytes: IV (for private key encryption)
- 4 bytes: Encrypted private key length (uint32, big-endian)
- N bytes: AES-encrypted RSA private key
- 4 bytes: RSA-encrypted AES key length (uint32, big-endian)
- M bytes: RSA-encrypted AES key
- 16 bytes: IV (for AES file encryption)
- Remaining bytes: AES-encrypted file content

## Files
- main.cpp – source code (single file)
- hybrid_filecrypt / hybrid_filecrypt.exe – compiled binary

## Compilation and Run (All Platforms)

```bash_and_zsh
# ===== Linux (Kali / Ubuntu / Debian) =====
sudo apt update
sudo apt install libcrypto++-dev
g++ -std=c++17 main.cpp -o hybrid_filecrypt -lcryptopp
./hybrid_filecrypt

# ===== macOS =====
brew install cryptopp
g++ -std=c++17 main.cpp -o hybrid_filecrypt -lcryptopp
./hybrid_filecrypt

# ===== Windows (MinGW / MSYS2) =====
pacman -S mingw-w64-x86_64-gcc mingw-w64-x86_64-cryptopp
g++ -std=c++17 main.cpp -o hybrid_filecrypt.exe -lcryptopp -lws2_32
./hybrid_filecrypt.exe
