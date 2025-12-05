<?php

declare(strict_types=1);

namespace CoinLib\Tests;

use CoinLib\ECC\Secp256k1;
use CoinLib\Wallet\PrivateKey;
use PHPUnit\Framework\TestCase;

class Secp256k1Test extends TestCase
{
    public function testPublicKeyFromPrivOne(): void
    {
        $curve = new Secp256k1();
        $privHex = '1';
        $pub = $curve->privateToPublic($privHex, true);
        $this->assertSame('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', strtolower($pub));
    }

    public function testSignAndVerify(): void
    {
        $curve = new Secp256k1();
        $priv = PrivateKey::fromHex($curve, '1');
        $hash = $curve->hashMessage('hello');
        $sig = $curve->sign($hash, $priv->toHex());
        $this->assertTrue($curve->verify($hash, $sig, $priv->getPublicKey()->toHex()));
    }
}
