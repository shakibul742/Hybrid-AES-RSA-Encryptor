/*
Hybrid AES + RSA file encryptor/decryptor using Crypto++
- AES-256-CBC for file data
- RSA-OAEP for wrapping the AES key
- RSA private key is encrypted with user passphrase and stored in file header
- Works on any file type (binary-safe)
- ALWAYS in-place encrypt/decrypt: same file name, content changes
- Cross-platform: Linux, Windows, macOS (header guarded for htonl/ntohl)
- Requires Crypto++ library
*/

#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <limits>
#include <stdexcept>
#include <cstdint>      // for uint32_t
#include <cstdio>       // for std::rename

// ---- Platform-specific includes for htonl/ntohl ----
#ifdef _WIN32
    #include <winsock2.h>   // htonl, ntohl on Windows
    #pragma comment(lib, "Ws2_32.lib")
#else
    #include <arpa/inet.h>  // htonl, ntohl on Linux/macOS
#endif

// Crypto++ headers
#include <cryptopp/osrng.h>
#include <cryptopp/secblock.h>
#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/filters.h>
#include <cryptopp/rsa.h>
#include <cryptopp/pssr.h>
#include <cryptopp/sha.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/cryptlib.h>

using namespace CryptoPP;
using std::string;

// -------- Helper functions --------

// Read whole file (binary-safe) into std::string
static bool readFileBinary(const string &path, std::string &out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    out.assign((std::istreambuf_iterator<char>(in)),
                std::istreambuf_iterator<char>());
    return true;
}

// Write std::string to file (binary-safe)
static bool writeFileBinary(const string &path, const std::string &data) {
    std::ofstream out(path, std::ios::binary);
    if (!out) return false;
    out.write(data.data(), data.size());
    return true;
}

// Derive a 32-byte key from passphrase using PBKDF2(SHA256)
static SecByteBlock deriveKeyFromPassphrase(const string &passphrase,
                                            const byte *salt, size_t saltLen,
                                            unsigned int iterations = 20000) {
    SecByteBlock key(32); // AES-256
    PKCS5_PBKDF2_HMAC<SHA256> pbkdf;
    pbkdf.DeriveKey(key, key.size(),
                    0,
                    reinterpret_cast<const byte*>(passphrase.data()), passphrase.size(),
                    salt, saltLen,
                    iterations);
    return key;
}

class HybridFileCrypto {
public:
    // File format (binary):
    // [4 bytes magic "HSF2"]
    // [16 bytes salt_for_passphrase_KDF]
    // [16 bytes iv_for_encrypting_private_key]
    // [4 bytes uint32 encrypted_private_key_length (big-endian)]
    // [encrypted_private_key bytes]
    // [4 bytes uint32 rsa_encrypted_aes_key_length (big-endian)]
    // [rsa_encrypted_aes_key bytes]
    // [16 bytes iv_for_file_AES]
    // [AES-encrypted file body bytes]

    static bool encryptFile(const string &inputPath,
                            const string &outputPathUser,
                            const string &passphrase) {
        try {
            // In-place: if input == output, use temp file then rename
            string outputPath = outputPathUser;
            bool inPlace = (inputPath == outputPathUser);
            if (inPlace) {
                outputPath = inputPath + ".enc_tmp";
            }

            std::string plaintext;
            if (!readFileBinary(inputPath, plaintext)) {
                std::cerr << "[!] Failed to read input file: " << inputPath << "\n";
                return false;
            }

            AutoSeededRandomPool rng;

            // 1) Generate RSA keypair (2048 bits)
            InvertibleRSAFunction params;
            params.GenerateRandomWithKeySize(rng, 2048);
            RSA::PrivateKey privateKey(params);
            RSA::PublicKey publicKey(params);

            // 2) Generate random AES key (file encryption) and IV
            SecByteBlock fileAesKey(AES::MAX_KEYLENGTH); // 32 bytes
            SecByteBlock fileIv(AES::BLOCKSIZE);         // 16 bytes
            rng.GenerateBlock(fileAesKey, fileAesKey.size());
            rng.GenerateBlock(fileIv, fileIv.size());

            // 3) Encrypt AES key with RSA OAEP
            RSAES_OAEP_SHA_Encryptor rsaEncrypt(publicKey);
            size_t rsaEncLen = rsaEncrypt.CiphertextLength(fileAesKey.size());
            SecByteBlock rsaEncryptedAesKey(rsaEncLen);
            rsaEncrypt.Encrypt(rng, fileAesKey, fileAesKey.size(), rsaEncryptedAesKey);

            // 4) Serialize private key to DER string
            std::string privKeyStr;
            {
                StringSink sink(privKeyStr);
                privateKey.DEREncode(sink);
            }

            // 5) Derive symmetric key from passphrase with random salt, then encrypt private key using AES-CBC
            SecByteBlock salt(16);
            rng.GenerateBlock(salt, salt.size());
            SecByteBlock passKey = deriveKeyFromPassphrase(passphrase, salt.BytePtr(), salt.size(), 20000);

            SecByteBlock privIv(AES::BLOCKSIZE);
            rng.GenerateBlock(privIv, privIv.size());

            std::string encryptedPrivKey;
            CBC_Mode<AES>::Encryption aesPrivEnc;
            aesPrivEnc.SetKeyWithIV(passKey, passKey.size(), privIv);
            StringSource ssPriv(privKeyStr, true,
                new StreamTransformationFilter(aesPrivEnc,
                    new StringSink(encryptedPrivKey)
                )
            );

            // 6) Encrypt file body with fileAesKey + fileIv
            std::string cipherBody;
            CBC_Mode<AES>::Encryption aesFileEnc;
            aesFileEnc.SetKeyWithIV(fileAesKey, fileAesKey.size(), fileIv);
            StringSource ssFile(
                reinterpret_cast<const byte*>(plaintext.data()), plaintext.size(), true,
                new StreamTransformationFilter(aesFileEnc,
                    new StringSink(cipherBody)
                )
            );

            // 7) Write output file with header and body
            std::ofstream out(outputPath, std::ios::binary);
            if (!out) {
                std::cerr << "[!] Failed to open output file for writing: " << outputPath << "\n";
                return false;
            }

            // magic
            const char magic[4] = { 'H', 'S', 'F', '2' };
            out.write(magic, 4);

            // salt (16)
            out.write(reinterpret_cast<const char*>(salt.BytePtr()), salt.size());

            // privIv (16)
            out.write(reinterpret_cast<const char*>(privIv.BytePtr()), privIv.size());

            // encryptedPrivKey length (4 bytes big-endian)
            uint32_t ePrivLen = static_cast<uint32_t>(encryptedPrivKey.size());
            uint32_t ePrivLenBE = htonl(ePrivLen);
            out.write(reinterpret_cast<const char*>(&ePrivLenBE), sizeof(ePrivLenBE));

            // encryptedPrivKey bytes
            out.write(encryptedPrivKey.data(), encryptedPrivKey.size());

            // rsaEncryptedAesKey length (4 bytes big-endian)
            uint32_t rsaLen = static_cast<uint32_t>(rsaEncryptedAesKey.size());
            uint32_t rsaLenBE = htonl(rsaLen);
            out.write(reinterpret_cast<const char*>(&rsaLenBE), sizeof(rsaLenBE));

            // rsaEncryptedAesKey bytes
            out.write(reinterpret_cast<const char*>(rsaEncryptedAesKey.BytePtr()),
                      rsaEncryptedAesKey.size());

            // fileIv (16)
            out.write(reinterpret_cast<const char*>(fileIv.BytePtr()), fileIv.size());

            // cipherBody
            out.write(cipherBody.data(), cipherBody.size());

            out.close();

            // If in-place, rename temp file over original
            if (inPlace) {
                if (std::rename(outputPath.c_str(), inputPath.c_str()) != 0) {
                    std::cerr << "[!] Failed to rename temp encrypted file over original.\n";
                    return false;
                }
                std::cout << "[+] Encryption complete.\n";
                std::cout << "    File overwritten with encrypted data: " << inputPath << "\n";
            } else {
                std::cout << "[+] Encryption complete.\n";
                std::cout << "    Encrypted file: " << outputPath << "\n";
            }

            std::cout << "    IMPORTANT: Keep your passphrase safe. Without it, you cannot decrypt.\n";
            return true;
        } catch (const CryptoPP::Exception &e) {
            std::cerr << "[!] Crypto++ error during encryption: " << e.what() << "\n";
            return false;
        } catch (const std::exception &e) {
            std::cerr << "[!] Error during encryption: " << e.what() << "\n";
            return false;
        }
    }

    static bool decryptFile(const string &inputPath,
                            const string &outputPathUser,
                            const string &passphrase) {
        try {
            // In-place: if input == output, use temp file then rename
            string outputPath = outputPathUser;
            bool inPlace = (inputPath == outputPathUser);
            if (inPlace) {
                outputPath = inputPath + ".dec_tmp";
            }

            std::ifstream in(inputPath, std::ios::binary);
            if (!in) {
                std::cerr << "[!] Failed to open encrypted file: " << inputPath << "\n";
                return false;
            }

            // Read magic
            char magic[4];
            in.read(magic, 4);
            if (in.gcount() != 4 || magic[0] != 'H' || magic[1] != 'S' ||
                magic[2] != 'F' || magic[3] != '2') {
                std::cerr << "[!] Not a recognized encrypted file (magic mismatch).\n";
                return false;
            }

            // Read salt (16)
            SecByteBlock salt(16);
            in.read(reinterpret_cast<char*>(salt.BytePtr()), salt.size());
            if (in.gcount() != static_cast<std::streamsize>(salt.size())) {
                std::cerr << "[!] Failed to read salt.\n";
                return false;
            }

            // Read privIv (16)
            SecByteBlock privIv(AES::BLOCKSIZE);
            in.read(reinterpret_cast<char*>(privIv.BytePtr()), privIv.size());
            if (in.gcount() != static_cast<std::streamsize>(privIv.size())) {
                std::cerr << "[!] Failed to read private-key IV.\n";
                return false;
            }

            // Read encryptedPrivKey length
            uint32_t ePrivLenBE;
            in.read(reinterpret_cast<char*>(&ePrivLenBE), sizeof(ePrivLenBE));
            if (in.gcount() != sizeof(ePrivLenBE)) {
                std::cerr << "[!] Failed to read encrypted private key length.\n";
                return false;
            }
            uint32_t ePrivLen = ntohl(ePrivLenBE);

            // Read encryptedPrivKey bytes
            std::string encryptedPrivKey(ePrivLen, '\0');
            in.read(&encryptedPrivKey[0], ePrivLen);
            if (in.gcount() != static_cast<std::streamsize>(ePrivLen)) {
                std::cerr << "[!] Failed to read encrypted private key bytes.\n";
                return false;
            }

            // Read rsaEncryptedAesKey length
            uint32_t rsaLenBE;
            in.read(reinterpret_cast<char*>(&rsaLenBE), sizeof(rsaLenBE));
            if (in.gcount() != sizeof(rsaLenBE)) {
                std::cerr << "[!] Failed to read RSA-encrypted AES key length.\n";
                return false;
            }
            uint32_t rsaLen = ntohl(rsaLenBE);

            // Read rsaEncryptedAesKey bytes
            SecByteBlock rsaEncryptedAesKey(rsaLen);
            in.read(reinterpret_cast<char*>(rsaEncryptedAesKey.BytePtr()),
                    rsaEncryptedAesKey.size());
            if (in.gcount() != static_cast<std::streamsize>(rsaEncryptedAesKey.size())) {
                std::cerr << "[!] Failed to read RSA-encrypted AES key bytes.\n";
                return false;
            }

            // Read fileIv (16)
            SecByteBlock fileIv(AES::BLOCKSIZE);
            in.read(reinterpret_cast<char*>(fileIv.BytePtr()), fileIv.size());
            if (in.gcount() != static_cast<std::streamsize>(fileIv.size())) {
                std::cerr << "[!] Failed to read file IV.\n";
                return false;
            }

            // Read AES-encrypted body
            std::string cipherBody((std::istreambuf_iterator<char>(in)),
                                    std::istreambuf_iterator<char>());
            in.close();

            if (cipherBody.empty()) {
                std::cerr << "[!] Encrypted file body is empty.\n";
                return false;
            }

            // Derive passKey from passphrase + salt
            SecByteBlock passKey = deriveKeyFromPassphrase(passphrase, salt.BytePtr(), salt.size(), 20000);

            // Decrypt private key bytes using passKey + privIv
            std::string privKeyDer;
            try {
                CBC_Mode<AES>::Decryption aesPrivDec;
                aesPrivDec.SetKeyWithIV(passKey, passKey.size(), privIv);
                StringSource ssDec(encryptedPrivKey, true,
                    new StreamTransformationFilter(aesPrivDec,
                        new StringSink(privKeyDer)
                    )
                );
            } catch (...) {
                std::cerr << "[!] Failed to decrypt private key. Wrong passphrase?\n";
                return false;
            }

            // Reconstruct RSA private key from DER
            RSA::PrivateKey privateKey;
            try {
                ByteQueue q;
                q.Put(reinterpret_cast<const byte*>(privKeyDer.data()), privKeyDer.size());
                q.MessageEnd();
                privateKey.BERDecode(q);
            } catch (...) {
                std::cerr << "[!] Failed to parse RSA private key. Decryption or format error.\n";
                return false;
            }

            // Use private key to decrypt AES file key
            RSAES_OAEP_SHA_Decryptor rsaDecrypt(privateKey);
            size_t maxPlain = rsaDecrypt.MaxPlaintextLength(rsaEncryptedAesKey.size());
            SecByteBlock recoveredFileKey(maxPlain);

            AutoSeededRandomPool rng;
            DecodingResult result = rsaDecrypt.Decrypt(
                rng,
                rsaEncryptedAesKey, rsaEncryptedAesKey.size(),
                recoveredFileKey
            );
            if (!result.isValidCoding) {
                std::cerr << "[!] RSA decryption failed (cannot recover AES file key). Wrong data or corrupted file.\n";
                return false;
            }
            recoveredFileKey.resize(result.messageLength);

            // Decrypt file body with recoveredFileKey + fileIv
            std::string recoveredPlain;
            try {
                CBC_Mode<AES>::Decryption aesFileDec;
                aesFileDec.SetKeyWithIV(recoveredFileKey, recoveredFileKey.size(), fileIv);
                StringSource ssFileDec(
                    reinterpret_cast<const byte*>(cipherBody.data()), cipherBody.size(), true,
                    new StreamTransformationFilter(aesFileDec,
                        new StringSink(recoveredPlain)
                    )
                );
            } catch (...) {
                std::cerr << "[!] AES file decryption failed. Data corrupted or wrong key.\n";
                return false;
            }

            // Write output (temp if in-place)
            if (!writeFileBinary(outputPath, recoveredPlain)) {
                std::cerr << "[!] Failed to write decrypted output file: " << outputPath << "\n";
                return false;
            }

            if (inPlace) {
                if (std::rename(outputPath.c_str(), inputPath.c_str()) != 0) {
                    std::cerr << "[!] Failed to rename temp decrypted file over original.\n";
                    return false;
                }
                std::cout << "[+] Decryption complete.\n";
                std::cout << "    File restored to original content: " << inputPath << "\n";
            } else {
                std::cout << "[+] Decryption complete.\n";
                std::cout << "    Decrypted file: " << outputPath << "\n";
            }

            return true;

        } catch (const CryptoPP::Exception &e) {
            std::cerr << "[!] Crypto++ error during decryption: " << e.what() << "\n";
            return false;
        } catch (const std::exception &e) {
            std::cerr << "[!] Error during decryption: " << e.what() << "\n";
            return false;
        }
    }
};

// -------- CLI menu --------

void showMenu() {
    std::cout << "\n==== Hybrid AES + RSA File Crypto ====\n";
    std::cout << "1) Encrypt file (in-place)\n";
    std::cout << "2) Decrypt file (in-place)\n";
    std::cout << "3) Exit\n";
    std::cout << "Choose option: ";
}

int main() {
    while (true) {
        showMenu();
        int choice = 0;
        if (!(std::cin >> choice)) {
            std::cerr << "[!] Invalid input. Exiting.\n";
            return 1;
        }
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

        if (choice == 3) {
            std::cout << "Goodbye!\n";
            break;
        }

        string path, passphrase;
        if (choice == 1) {
            std::cout << "Enter path of file to ENCRYPT (will be overwritten): ";
            std::getline(std::cin, path);

            std::cout << "Enter passphrase (remember it!): ";
            std::getline(std::cin, passphrase);

            if (!HybridFileCrypto::encryptFile(path, path, passphrase)) {
                std::cerr << "[!] Encryption failed.\n";
            }
        } else if (choice == 2) {
            std::cout << "Enter path of file to DECRYPT (will be overwritten): ";
            std::getline(std::cin, path);

            std::cout << "Enter passphrase used at encryption: ";
            std::getline(std::cin, passphrase);

            if (!HybridFileCrypto::decryptFile(path, path, passphrase)) {
                std::cerr << "[!] Decryption failed.\n";
            }
        } else {
            std::cout << "[!] Invalid choice. Please select 1, 2, or 3.\n";
        }
    }
    return 0;
}
