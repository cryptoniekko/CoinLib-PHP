<?php

declare(strict_types=1);

namespace CoinLib\Tests;

use CoinLib\Addresses\AddressFactory;
use CoinLib\ECC\Secp256k1;
use CoinLib\Wallet\PrivateKey;
use PHPUnit\Framework\TestCase;

class AddressFactoryTest extends TestCase
{
    public function testAddressFormats(): void
    {
        $curve = new Secp256k1();
        $priv = PrivateKey::fromHex($curve, '1');
        $pub = $priv->getPublicKey();

        $p2pkh = AddressFactory::p2pkh($pub);
        $p2sh = AddressFactory::p2shP2wpkh($pub);
        $bech32 = AddressFactory::bech32($pub);

        $this->assertMatchesRegularExpression('/^1[1-9A-HJ-NP-Za-km-z]{20,}/', $p2pkh);
        $this->assertMatchesRegularExpression('/^3[1-9A-HJ-NP-Za-km-z]{20,}/', $p2sh);
        $this->assertStringStartsWith('bc1', $bech32);
    }
}
