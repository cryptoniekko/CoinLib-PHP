<?php

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use CoinLib\Addresses\AddressFactory;
use CoinLib\BIP\Bip32;
use CoinLib\BIP\Bip39;
use CoinLib\BIP\Taproot;
use CoinLib\ECC\Secp256k1;
use CoinLib\Wallet\PrivateKey;

// Deterministic private key for reproducible output (k = 1)
$curve = new Secp256k1();
$priv = PrivateKey::fromHex($curve, '1');
$pub = $priv->getPublicKey(true); // compressed

// Addresses
$p2pkh = AddressFactory::p2pkh($pub);
$p2sh = AddressFactory::p2shP2wpkh($pub);
$bech32 = AddressFactory::bech32($pub);
$taproot = (new Taproot($curve))->addressFromInternalKey($pub);

// Sign & verify
$message = 'hello world';
$hash = $curve->hashMessage($message);
$sig = $curve->sign($hash, $priv->toHex());
$valid = $curve->verify($hash, $sig, $pub->toHex());

// BIP39 with the real English wordlist (ensure src/BIP/wordlists/english.txt is present)
$bip39 = new Bip39();
// Use fresh entropy to avoid repeated words; set to str_repeat("\x00", 16) for the canonical test vector
$entropy = random_bytes(16); // 128-bit random entropy
$mnemonic = $bip39->entropyToMnemonic($entropy);
$seed = $bip39->mnemonicToSeed($mnemonic, 'pass');

// BIP32 derivations from the deterministic seed
$bip32 = new Bip32($curve);
$master = $bip32->masterFromSeed($seed);
$child44 = $bip32->derivePath($master, "m/44'/0'/0'/0/0");
$child49 = $bip32->derivePath($master, "m/49'/0'/0'/0/0");
$child84 = $bip32->derivePath($master, "m/84'/0'/0'/0/0");

// Output
echo "== Keypair ==" . PHP_EOL;
echo "Priv (hex): " . $priv->toHex() . PHP_EOL;
echo "Pub (compressed hex): " . $pub->toHex() . PHP_EOL;
echo PHP_EOL;

echo "== Addresses (k=1) ==" . PHP_EOL;
echo "P2PKH:      {$p2pkh}" . PHP_EOL;
echo "P2SH-P2WPKH: {$p2sh}" . PHP_EOL;
echo "Bech32 v0:  {$bech32}" . PHP_EOL;
echo "Taproot v1: {$taproot}" . PHP_EOL;
echo PHP_EOL;

echo "== ECDSA ==" . PHP_EOL;
echo "Msg:   {$message}" . PHP_EOL;
echo "Hash:  {$hash}" . PHP_EOL;
echo "Sig r: {$sig['r']}" . PHP_EOL;
echo "Sig s: {$sig['s']}" . PHP_EOL;
echo "Verify: " . ($valid ? 'OK' : 'FAIL') . PHP_EOL;
echo PHP_EOL;

echo "== BIP39 demo (synthetic list) ==" . PHP_EOL;
echo "Mnemonic: {$mnemonic}" . PHP_EOL;
echo "Seed hex: {$seed}" . PHP_EOL;
echo PHP_EOL;

echo "== BIP32 derivations from seed (bech32 for 84', p2pkh for 44', p2sh-p2wpkh for 49') ==" . PHP_EOL;
echo "44' addr (P2PKH):      " . $bip32->p2pkh($child44) . PHP_EOL;
echo "49' addr (P2SH-P2WPKH): " . $bip32->p2shP2wpkh($child49) . PHP_EOL;
echo "84' addr (Bech32):      " . $bip32->bech32($child84) . PHP_EOL;
