<?php

declare(strict_types=1);

namespace CoinLib\BIP;

use CoinLib\Addresses\AddressFactory;
use CoinLib\ECC\Secp256k1;
use CoinLib\Math\BigInt;
use CoinLib\Wallet\PrivateKey;
use CoinLib\Wallet\PublicKey;

class Bip32Node
{
    public int $depth;
    public int $index;
    public string $chainCode; // 32 bytes
    public ?PrivateKey $privateKey;
    public PublicKey $publicKey;
    public string $parentFingerprint; // 4 bytes

    public function __construct(int $depth, int $index, string $chainCode, ?PrivateKey $priv, PublicKey $pub, string $parentFingerprint)
    {
        $this->depth = $depth;
        $this->index = $index;
        $this->chainCode = $chainCode;
        $this->privateKey = $priv;
        $this->publicKey = $pub;
        $this->parentFingerprint = $parentFingerprint;
    }
}

class Bip32
{
    private Secp256k1 $curve;

    public function __construct(?Secp256k1 $curve = null)
    {
        $this->curve = $curve ?? new Secp256k1();
    }

    public function masterFromSeed(string $seedHex): Bip32Node
    {
        $seed = hex2bin($seedHex);
        $I = hash_hmac('sha512', $seed, 'Bitcoin seed', true);
        $IL = substr($I, 0, 32);
        $IR = substr($I, 32);
        $d = BigInt::fromBinary($IL);
        $priv = new PrivateKey($this->curve, $d);
        $pub = $priv->getPublicKey();
        $fingerprint = $this->fingerprint($pub);
        return new Bip32Node(0, 0, $IR, $priv, $pub, $fingerprint);
    }

    public function derivePath(Bip32Node $node, string $path): Bip32Node
    {
        $segments = array_filter(explode('/', $path), fn ($p) => $p !== '' && $p !== 'm');
        $current = $node;
        foreach ($segments as $seg) {
            $hardened = str_ends_with($seg, "'") || str_ends_with($seg, 'h');
            $index = (int) rtrim($seg, "'h");
            if ($index < 0 || $index > 0x7fffffff) {
                throw new \InvalidArgumentException('Invalid index in path');
            }
            $current = $this->ckdPriv($current, $index, $hardened);
        }
        return $current;
    }

    public function p2pkh(Bip32Node $node): string
    {
        return AddressFactory::p2pkh($node->publicKey);
    }

    public function p2shP2wpkh(Bip32Node $node): string
    {
        return AddressFactory::p2shP2wpkh($node->publicKey);
    }

    public function bech32(Bip32Node $node): string
    {
        return AddressFactory::bech32($node->publicKey);
    }

    private function ckdPriv(Bip32Node $parent, int $index, bool $hardened): Bip32Node
    {
        if ($parent->privateKey === null) {
            throw new \InvalidArgumentException('Cannot derive hardened child from public-only node');
        }
        $data = '';
        if ($hardened) {
            $data .= "\x00" . hex2bin($parent->privateKey->toHex());
            $index |= 0x80000000;
        } else {
            $data .= hex2bin($parent->publicKey->toHex());
        }
        $data .= pack('N', $index);
        $I = hash_hmac('sha512', $data, $parent->chainCode, true);
        $IL = substr($I, 0, 32);
        $IR = substr($I, 32);
        $ilNum = BigInt::fromBinary($IL);
        if ($ilNum->compare($this->curve->getOrder()) >= 0 || $ilNum->isZero()) {
            return $this->ckdPriv($parent, $index + 1, $hardened); // retry per spec
        }
        $childPrivScalar = $ilNum->add(BigInt::fromHex($parent->privateKey->toHex()))->mod($this->curve->getOrder());
        $childPriv = new PrivateKey($this->curve, $childPrivScalar);
        $childPub = $childPriv->getPublicKey(true);
        $fp = $this->fingerprint($parent->publicKey);
        return new Bip32Node($parent->depth + 1, $index, $IR, $childPriv, $childPub, $fp);
    }

    private function fingerprint(PublicKey $pub): string
    {
        $hash = hash('ripemd160', hash('sha256', hex2bin($pub->toHex()), true), true);
        return substr($hash, 0, 4);
    }
}
