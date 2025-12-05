<?php

declare(strict_types=1);

namespace CoinLib\Wallet;

use CoinLib\ECC\Point;
use CoinLib\ECC\Secp256k1;
use CoinLib\Math\BigInt;

class PrivateKey
{
    private Secp256k1 $curve;
    private BigInt $d;

    public function __construct(Secp256k1 $curve, BigInt $scalar)
    {
        $this->curve = $curve;
        if ($scalar->compare(BigInt::one()) < 0 || $scalar->compare($curve->getOrder()->sub(BigInt::one())) > 0) {
            throw new \InvalidArgumentException('Private key out of range');
        }
        $this->d = $scalar;
    }

    public static function generate(Secp256k1 $curve): self
    {
        $d = BigInt::randomBelow($curve->getOrder());
        return new self($curve, $d);
    }

    public static function fromHex(Secp256k1 $curve, string $hex): self
    {
        return new self($curve, BigInt::fromHex($hex));
    }

    public function getPublicKey(bool $compressed = true): PublicKey
    {
        $point = Point::mul($this->d, $this->curve->getGenerator());
        if ($point === Point::INFINITY) {
            throw new \RuntimeException('Invalid derived public key');
        }
        /** @var Point $point */
        return new PublicKey($this->curve, $point, $compressed);
    }

    public function toHex(): string
    {
        return $this->d->toHex(64);
    }

    public function sign(string $hashHex): array
    {
        return $this->curve->sign($hashHex, $this->toHex());
    }
}
