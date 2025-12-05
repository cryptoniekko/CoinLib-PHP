<?php

declare(strict_types=1);

namespace CoinLib\Tests;

use CoinLib\BIP\Bip32;
use CoinLib\ECC\Secp256k1;
use PHPUnit\Framework\TestCase;

class Bip32Test extends TestCase
{
    public function testDeriveAndSign(): void
    {
        $curve = new Secp256k1();
        $bip32 = new Bip32($curve);
        $seed = '000102030405060708090a0b0c0d0e0f';
        $master = $bip32->masterFromSeed($seed);
        $child = $bip32->derivePath($master, "m/0/1");

        $hash = $curve->hashMessage('bip32-test');
        $sig = $child->privateKey?->sign($hash);
        $this->assertNotNull($sig);
        $this->assertTrue($curve->verify($hash, $sig, $child->publicKey->toHex()));

        $addr = $bip32->p2pkh($child);
        $this->assertStringStartsWith('1', $addr);
    }
}
