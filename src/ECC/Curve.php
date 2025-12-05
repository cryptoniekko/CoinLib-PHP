<?php

declare(strict_types=1);

namespace CoinLib\ECC;

use CoinLib\Math\BigInt;
use CoinLib\Math\Mod;

class Curve
{
    private BigInt $p;
    private BigInt $a;
    private BigInt $b;

    public function __construct(string $pHex, string $aHex, string $bHex)
    {
        $this->p = BigInt::fromHex($pHex);
        $this->a = BigInt::fromHex($aHex);
        $this->b = BigInt::fromHex($bHex);
    }

    public function contains(BigInt $x, BigInt $y): bool
    {
        $p = $this->p;
        $y2 = $y->pow(BigInt::fromDecimal('2'))->mod($p);
        $x3 = $x->pow(BigInt::fromDecimal('3'))->mod($p);
        $ax = Mod::mul($this->a, $x, $p);
        $rhs = Mod::add(Mod::add($x3, $ax, $p), $this->b->mod($p), $p);
        return $y2->compare($rhs) === 0;
    }

    public function getP(): BigInt
    {
        return $this->p;
    }

    public function getA(): BigInt
    {
        return $this->a;
    }

    public function getB(): BigInt
    {
        return $this->b;
    }
}
