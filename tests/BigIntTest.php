<?php

declare(strict_types=1);

namespace CoinLib\Tests;

use CoinLib\Math\BigInt;
use PHPUnit\Framework\TestCase;

class BigIntTest extends TestCase
{
    public function testBasicOps(): void
    {
        $a = BigInt::fromDecimal('10');
        $b = BigInt::fromDecimal('3');
        $this->assertSame('13', $a->add($b)->toDecimal());
        $this->assertSame('7', $a->sub($b)->toDecimal());
        $this->assertSame('30', $a->mul($b)->toDecimal());
        $this->assertSame('3', $a->div($b)->toDecimal());
    }

    public function testModAndInverse(): void
    {
        $a = BigInt::fromDecimal('3');
        $m = BigInt::fromDecimal('11');
        $inv = $a->invMod($m);
        $this->assertSame('4', $inv->toDecimal()); // 3*4=12 mod 11 =1
        $this->assertSame('1', $a->mul($inv)->mod($m)->toDecimal());
    }

    public function testHexAndBinaryRoundTrip(): void
    {
        $hex = '00ff10';
        $bi = BigInt::fromHex($hex);
        $this->assertSame('ff10', $bi->toHex());
        $bin = $bi->toBinary(3);
        $this->assertSame($bin, hex2bin('00ff10'));
    }
}
