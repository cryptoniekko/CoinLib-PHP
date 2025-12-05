<?php

declare(strict_types=1);

namespace CoinLib\Math;

class Mod
{
    public static function add(BigInt $a, BigInt $b, BigInt $m): BigInt
    {
        return $a->add($b)->mod($m);
    }

    public static function sub(BigInt $a, BigInt $b, BigInt $m): BigInt
    {
        return $a->sub($b)->mod($m);
    }

    public static function mul(BigInt $a, BigInt $b, BigInt $m): BigInt
    {
        return $a->mul($b)->mod($m);
    }

    public static function pow(BigInt $a, BigInt $e, BigInt $m): BigInt
    {
        return $a->powMod($e, $m);
    }

    public static function inv(BigInt $a, BigInt $m): BigInt
    {
        return $a->invMod($m);
    }
}
