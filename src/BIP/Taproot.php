<?php

declare(strict_types=1);

namespace CoinLib\BIP;

use CoinLib\Addresses\Bech32;
use CoinLib\ECC\Point;
use CoinLib\ECC\Secp256k1;
use CoinLib\Math\BigInt;
use CoinLib\Math\Mod;
use CoinLib\Wallet\PublicKey;

class Taproot
{
    private Secp256k1 $curve;

    public function __construct(?Secp256k1 $curve = null)
    {
        $this->curve = $curve ?? new Secp256k1();
    }

    public function addressFromInternalKey(PublicKey $internal, string $hrp = 'bc'): string
    {
        $point = $this->toEvenY($internal->getPoint());
        $tweak = $this->taggedHash('TapTweak', hex2bin($point->getX()->toHex(64)) ?? '');
        $tweakInt = BigInt::fromHex($tweak)->mod($this->curve->getOrder());
        $tweaked = Point::add($point, Point::mul($tweakInt, $this->curve->getGenerator()));
        if ($tweaked === Point::INFINITY) {
            throw new \RuntimeException('Invalid taproot tweak');
        }
        /** @var Point $tweaked */
        $xOnly = hex2bin($tweaked->getX()->toHex(64)) ?? '';
        $witprog = $xOnly; // 32 bytes
        return Bech32::encodeSegwit($hrp, 1, $witprog, true);
    }

    private function toEvenY(Point $p): Point
    {
        if ($p->getY()->isEven()) {
            return $p;
        }
        $y = $this->curve->getCurve()->getP()->sub($p->getY());
        return new Point($this->curve->getCurve(), $p->getX(), $y, $this->curve->getOrder());
    }

    private function taggedHash(string $tag, string $msg): string
    {
        $tagHash = hash('sha256', $tag, true);
        return hash('sha256', $tagHash . $tagHash . $msg);
    }
}
