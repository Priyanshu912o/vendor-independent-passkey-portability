# Vendor-Independent Passkey Portability (VIPP)

**Moving FIDO2 / WebAuthn Passkeys Between Android Devices Without a Cloud Account**

> **Authors:** Priyanshu Sharma (`2310110671`) and Mahendra Malireddy (`2310110663`)  
> **Supervisor:** Dr. Sweta Mishra, Department of Computer Science and Engineering, Shiv Nadar University, Delhi NCR

---

## Overview

Synced passkeys (Google Password Manager, Apple iCloud Keychain) solve device-loss recovery by backing up users' private signing keys to vendor clouds—turning the cloud into a single high-value breach target and locking users into one vendor ecosystem. Conversely, traditional hardware-bound passkeys cannot migrate when a user upgrades or switches devices.

**VIPP** introduces a third credential model: **portable, cloud-free FIDO2 passkeys** that work with unmodified WebAuthn relying parties (such as `github.com`, `webauthn.io`, and standard enterprise/consumer sites):

1. **60-Byte Hardware-Sealed Master Seed:** A single 32-byte CSPRNG `SEED` is encrypted at rest (`12B IV || 32B ciphertext || 16B GCM tag = 60 bytes`) under a reproducible 256-bit wrapping key computed via `HMAC-SHA256(chip_secret, "seed-wrap-v1")` inside Android Keystore (**StrongBox SE** or **TrustZone TEE**), gated on every single operation (`authTimeout = 0`) by `BiometricPrompt.CryptoObject(Mac)`.
2. **Zero Stored Per-Site Private Keys:** Website ECDSA P-256 (`ES256`) signing keys and credential IDs are deterministically derived on demand via RFC 5869 `HKDF-SHA256` with FIPS 186-5 384-bit wide modular reduction onto `secp256r1`, used for a single WebAuthn ceremony, and immediately zeroized from native Kotlin RAM.
3. **Native Android 14+ Credential Provider:** Implements `androidx.credentials.provider.CredentialProviderService` (`SeedCredentialProviderService`) and `AutofillService` (`VippAutofillService`), integrating directly into Chrome, Brave, and Android apps with zero server-side modifications.
4. **Offline QR + ECDH + 6-Digit SAS Device Pairing:** Transfers the root `SEED` and non-secret `(rpId, userName, userHandle, credentialId)` picker metadata over a direct local Wi-Fi / Mobile-Hotspot WebSocket encrypted under an ephemeral `secp256r1` ECDH + HKDF session key, hardened against active MITM attacks via a transcript-bound 6-digit Short Authentication String (SAS).

---

## Repository Structure

```text
├── app/                        # Flutter UI (Clean Architecture + BLoC) & Kotlin Native Core
│   ├── lib/
│   │   ├── core/               # Result/Failure types, GetIt DI, LAN discovery, QR painter
│   │   └── features/
│   │       ├── vault/          # Phase 1: Hardware Keystore setup, PRF probe, vault status
│   │       ├── credentials/    # Phases 2–3: Registered passkey directory & provider settings
│   │       ├── pairing/        # Phase 4: Offline WebSocket + QR + ECDH + 6-digit SAS UI
│   │       └── benchmark/      # Latency microbenchmarks & live ceremony telemetry
│   └── android/app/src/main/kotlin/com/vipp/passkey/
│       ├── crypto/             # HkdfSha256, Secp256r1KeyDeriver, AesGcmCipher, EcdhSasEngine
│       ├── webauthn/           # CborEncoder, AuthenticatorDataBuilder, CeremonyProcessor
│       ├── storage/            # KeystoreChipSecretManager, SeedVaultStorage, MetadataStore
│       ├── provider/           # SeedCredentialProviderService, Create/Get FragmentActivities
│       └── bridge/             # PasskeyCoreMethodHandler & secret-isolated PairingSessionManager
├── demo_rp/                    # Zero-dependency Python W3C WebAuthn Relying Party + Inspector
└── report/                     # Final B.Tech Project Report (main.tex + VIPP_Final_Report.pdf)
```

---

## Empirical Hardware Evaluation (Snapdragon 8s Gen 3 StrongBox SE, Android 16)

Evaluated on a physical Xiaomi POCO F6 (`SM8635`, StrongBox Secure Element active) paired cross-OEM offline with a Samsung Galaxy M35 5G (`SM-M356B`) and tested live against `github.com`:

| Metric | VIPP Prototype (Avg of 50 runs) | CASPER Baseline (USENIX '25) |
| :--- | :--- | :--- |
| Keystore PRF HMAC (`chip_secret` in StrongBox SE) | `62.005 ms` | — |
| AES-256-GCM Seed Unwrap (`60B` blob) | `0.118 ms` | — |
| HKDF-SHA256 + P-256 Key Derivation (`48B` FIPS 186-5) | `9.077 ms` | `224.000 ms` (PBKDF2) |
| ECDSA P-256 (`ES256`) Sign | `0.167 ms` | — |
| **CPU-Only Cryptographic Subtotal** | **`9.362 ms`** | — |
| **Total Login Ceremony Overhead** | **`71.367 ms`** (`80.001 ms` live on `github.com`) | **`+36.0 ms`** |
| **Persistent Vault Storage** | **`60 bytes` (local, `0` cloud)** | **`~13.86 GB` / 1M users (cloud)** |

Full microarchitectural analysis, WebAuthn parameter specifications, and MITM threat proofs are provided in [`report/VIPP_Final_Report.pdf`](report/VIPP_Final_Report.pdf) ([LaTeX source](report/main.tex)).

---

## Quick Start

### 1. Run Automated Verification Suites

```bash
# Native Kotlin JVM Crypto & WebAuthn Tests (RFC 5869, P-256, AES-GCM, ECDH/SAS, Ceremony)
cd app/android && ./gradlew testDebugUnitTest

# Flutter Static Analysis & Clean Architecture Loopback Pairing Tests
cd ../ && flutter analyze && flutter test

# Local Demo Relying Party Verification Tests (ES256, CBOR, Replay & Tamper Rejection)
cd ../demo_rp && python3 -m unittest discover -v
```

### 2. Build & Install on Android 14+ (`API 34+`)

```bash
cd app
flutter build apk --debug
flutter install
```

1. Open **VIPP Passkey** on Device A and tap **Create New Hardware Vault (Device A)**.
2. Tap **Set VIPP as Preferred Service** on the **Vault** tab to enable unrestricted background service binding and select **VIPP Portable Passkey Vault** as your Android Preferred Passkey Service.
3. In **Chrome** or **Brave** (*Settings → Autofill Services → Autofill using another service*), visit `https://github.com/settings/security` (or the local Demo RP below) and tap **Add a passkey**.

### 3. Optional Local Demo WebAuthn Relying Party (`localhost:8080`)

```bash
python3 demo_rp/server.py
adb reverse tcp:8080 tcp:8080
```

Open `http://localhost:8080` in Chrome/Brave on your Android device to test passkey registration, usernameless (`discoverable`) login, live `authenticatorData` flag decoding (`UP`, `UV`, `BE`, `BS`, `signCount = 0`), and one-click replay-attack rejection.

