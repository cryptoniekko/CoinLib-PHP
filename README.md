# PHP Secp256k1 (pure PHP)

Pure-PHP secp256k1 toolkit with BIP32/39/44 and Taproot. No external Bitcoin libraries; only standard PHP extensions. Includes ECDSA with RFC6979, Base58/Bech32 addresses, HD wallets, and a runnable demo.

## Features

- Secp256k1 curve with point math, RFC6979 deterministic ECDSA sign/verify, compressed/uncompressed pubkey parsing
- Big integer wrapper with GMP (preferred) and BCMath fallback
- Address encoders: Base58Check (P2PKH), nested P2SH-P2WPKH, Bech32 v0 (P2WPKH), Bech32m v1 (Taproot)
- BIP32 HD derivation, BIP39 mnemonics, BIP44 path helper, Taproot key-path tweak + address
- PSR-4 namespacing (`CoinLib\\`), no external bitcoin dependencies

## Requirements

- PHP >= 8.1
- Extensions: `ext-hash`, `ext-mbstring`; `ext-gmp` recommended (BCMath used when GMP unavailable)
- Composer (you can use the bundled `composer.phar`)

## Install

```bash
# from project root
php composer.phar install
```

## Source layout

```
src/
 ├── Math/        # BigInt wrapper (GMP/BCMath) and modular ops
 ├── ECC/         # Curve, Point, Secp256k1 (sign/verify, pubkey parsing)
 ├── Wallet/      # PrivateKey, PublicKey
 ├── Addresses/   # Base58, Bech32/Bech32m, AddressFactory
 └── BIP/         # Bip32, Bip39, Bip44 helper, Taproot, wordlists
examples/demo.php # end-to-end demo
```


## Quick start

Run the demo for a full walkthrough (keypair, addresses, sign/verify, BIP39/BIP32/Taproot):

```bash
php examples/demo.php
```

Minimal usage (generate key, addresses, sign/verify):

```php
use CoinLib\ECC\Secp256k1;
use CoinLib\Wallet\PrivateKey;
use CoinLib\Addresses\AddressFactory;

$curve = new Secp256k1();
$priv  = PrivateKey::generate($curve);
$pub   = $priv->getPublicKey(true);

echo "Private: " . $priv->toHex() . PHP_EOL;
echo "Public:  " . $pub->toHex() . PHP_EOL;
echo "P2PKH:   " . AddressFactory::p2pkh($pub) . PHP_EOL;

date_default_timezone_set('UTC');
$msg  = "hello";
$sig  = $priv->sign($msg);
$ok   = $curve->verify($msg, $sig, $pub);
echo "Verified: " . ($ok ? 'yes' : 'no') . PHP_EOL;
```

## BIP39

- Official English wordlist at `src/BIP/wordlists/english.txt` (2048 words)
- Generate mnemonic (128–256 bits, step 32): `Bip39::generateMnemonic($entropyBits)`
- Seed hex (64 bytes -> 128 hex chars): `Bip39::mnemonicToSeed($mnemonic, $passphrase)`

```php
use CoinLib\BIP\Bip39;

$mnemonic = Bip39::generateMnemonic(128);
$seedHex  = Bip39::mnemonicToSeed($mnemonic, "optional passphrase");
```

## BIP32 derivation

```php
use CoinLib\BIP\Bip32;
use CoinLib\ECC\Secp256k1;

$bip32  = new Bip32(new Secp256k1());
$master = $bip32->masterFromSeed($seedHex);
$child  = $bip32->derivePath($master, "m/84'/0'/0'/0/0");
$addr   = $bip32->bech32($child);
```

Helpers cover 44'/49'/84' for P2PKH, P2SH-P2WPKH, Bech32.

## Taproot

```php
use CoinLib\BIP\Taproot;
use CoinLib\ECC\Secp256k1;

$taproot = new Taproot(new Secp256k1());
$addr = $taproot->addressFromInternalKey($pubKey); // bc1p...
```

Uses BIP340 tweak and Bech32m encoding.

## Tests

```bash
php composer.phar test
```

Covers BigInt, secp256k1 sign/verify, address factory, BIP32, BIP39, Taproot.

## Notes

- For deterministic BIP39 examples, provide fixed entropy (e.g., `str_repeat("\x00", 16)`).
- Everything is ASCII; namespaces are PSR-4 under `CoinLib\\`.
- No external Bitcoin libraries are required; only standard PHP extensions.
