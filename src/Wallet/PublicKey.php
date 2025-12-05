<?php

declare(strict_types=1);

namespace CoinLib\Wallet;

use CoinLib\ECC\Point;
use CoinLib\ECC\Secp256k1;
use CoinLib\Math\BigInt;

class PublicKey
{
    private Secp256k1 $curve;
    private Point $point;
    private bool $compressed;

    public function __construct(Secp256k1 $curve, Point $point, bool $compressed = true)
    {
        $this->curve = $curve;
        $this->point = $point;
        $this->compressed = $compressed;
    }

    public static function fromHex(Secp256k1 $curve, string $hex): self
    {
        $point = $curve->publicKeyFromHex($hex);
        $compressed = substr($hex, 0, 2) !== '04';
        return new self($curve, $point, $compressed);
    }

    public function toHex(): string
    {
        $xHex = $this->point->getX()->toHex(64);
        $yHex = $this->point->getY()->toHex(64);
        if ($this->compressed) {
            $prefix = $this->point->getY()->isEven() ? '02' : '03';
            return $prefix . $xHex;
        }
        return '04' . $xHex . $yHex;
    }

    public function getPoint(): Point
    {
        return $this->point;
    }
}
