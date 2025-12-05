<?php

declare(strict_types=1);

namespace CoinLib\Tests;

use CoinLib\BIP\Taproot;
use CoinLib\ECC\Secp256k1;
use CoinLib\Wallet\PrivateKey;
use PHPUnit\Framework\TestCase;

class TaprootTest extends TestCase
{
    public function testTaprootAddressFromPrivOne(): void
    {
        $curve = new Secp256k1();
        $priv = PrivateKey::fromHex($curve, '1');
        $taproot = new Taproot($curve);
        $addr = $taproot->addressFromInternalKey($priv->getPublicKey());
        $this->assertStringStartsWith('bc1p', $addr);
        $this->assertGreaterThan(10, strlen($addr));
    }
}
