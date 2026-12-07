# GhostPixel

Military-grade, client-side encrypted image steganography.
Built by **Mckenzie Genzie**, 2nd Year Electrical and Communications Engineering student, PNG University of Technology (Unitech), Lae. KENZII LIVEWIRE.

## Security design

- AES-256-GCM authenticated encryption
- PBKDF2-HMAC-SHA512, 1,500,000 iterations
- HKDF-SHA512 key separation (cipher key, scatter seed, length mask)
- Optional keyfile (SHA-512) as a second factor
- Length-hiding padding (256-byte blocks, random fill)
- LSB matching (±1) instead of LSB replacement, resists chi-square steganalysis
- Key-seeded Feistel permutation scatters bits across the whole image
- Optional full-noise fill hides message length
- Dual-volume plausible deniability (real + decoy)
- Post-embed verification, SHA-256 fingerprint, strict CSP, zero network
- Auto-wipe on idle, on page hide, and double-Escape panic wipe

## Developer photo

Put your photo at `assets/developer.jpg` (or .jpeg / .png / .webp). It appears automatically in the Developer Profile section.

## Deploy on GitHub Pages

1. Push all files to the `main` branch.
2. Settings → Pages → Deploy from a branch → `main` → `/ (root)`.
3. Open `https://<username>.github.io/<repo>/`.

## Local test

python -m http.server 8000
Open http://localhost:8000

## Usage

Encode: choose a cover image, enter text or pick a file, set a password, optionally add a keyfile and a decoy, then download the PNG.
Decode: load the PNG, enter the password (and the keyfile if used).

Send the PNG as a file or document, never as a photo. Share the password and keyfile over a different channel.