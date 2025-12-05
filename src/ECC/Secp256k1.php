<?php

declare(strict_types=1);

namespace CoinLib\ECC;

use CoinLib\Math\BigInt;
use CoinLib\Math\Mod;

class Secp256k1
{
    public const P = 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F';
    public const N = 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141';
    public const A = '0';
    public const B = '7';
    public const GX = '79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798';
    public const GY = '483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8';

    private Curve $curve;
    private Point $g;
    private BigInt $n;

    public function __construct()
    {
        $this->curve = new Curve(self::P, self::A, self::B);
        $this->n = BigInt::fromHex(self::N);
        $this->g = new Point(
            $this->curve,
            BigInt::fromHex(self::GX),
            BigInt::fromHex(self::GY),
            $this->n
        );
    }

    public function getGenerator(): Point
    {
        return $this->g;
    }

    public function getCurve(): Curve
    {
        return $this->curve;
    }

    public function getOrder(): BigInt
    {
        return $this->n;
    }

    public function privateKeyIsValid(string $hex): bool
    {
        $d = BigInt::fromHex($hex);
        return $d->compare(BigInt::one()) >= 0 && $d->compare($this->n->sub(BigInt::one())) <= 0;
    }

    public function privateToPublic(string $privHex, bool $compressed = true): string
    {
        $d = BigInt::fromHex($privHex);
        $p = Point::mul($d, $this->g);
        if ($p === Point::INFINITY) {
            throw new \RuntimeException('Invalid private key');
        }
        /** @var Point $p */
        $xHex = $p->getX()->toHex(64);
        $yHex = $p->getY()->toHex(64);
        if ($compressed) {
            $prefix = $p->getY()->isEven() ? '02' : '03';
            return $prefix . $xHex;
        }
        return '04' . $xHex . $yHex;
    }

    public function sign(string $hashHex, string $privHex): array
    {
        $z = BigInt::fromHex(substr($hashHex, 0, 64));
        $d = BigInt::fromHex($privHex);
        $k = $this->deterministicK($z, $d);

        while (true) {
            $R = Point::mul($k, $this->g);
            if ($R === Point::INFINITY) {
                $k = $this->deterministicK($z, $d, $k);
                continue;
            }
            /** @var Point $R */
            $r = $R->getX()->mod($this->n);
            if ($r->isZero()) {
                $k = $this->deterministicK($z, $d, $k);
                continue;
            }
            $kInv = $k->invMod($this->n);
            $s = Mod::mul($kInv, $z->add($r->mul($d)), $this->n);
            if ($s->compare($this->n->div(BigInt::fromDecimal('2'))) === 1) {
                $s = $this->n->sub($s); // low-s
            }
            return [
                'r' => $r->toHex(64),
                's' => $s->toHex(64),
            ];
        }
    }

    public function verify(string $hashHex, array $sig, string $pubHex): bool
    {
        $r = BigInt::fromHex($sig['r'] ?? '0');
        $s = BigInt::fromHex($sig['s'] ?? '0');
        if ($r->compare(BigInt::one()) < 0 || $r->compare($this->n->sub(BigInt::one())) > 0) {
            return false;
        }
        if ($s->compare(BigInt::one()) < 0 || $s->compare($this->n->sub(BigInt::one())) > 0) {
            return false;
        }
        $z = BigInt::fromHex(substr($hashHex, 0, 64));
        $w = $s->invMod($this->n);
        $u1 = $z->mul($w)->mod($this->n);
        $u2 = $r->mul($w)->mod($this->n);
        $Q = $this->parsePublicKey($pubHex);
        $p1 = Point::mul($u1, $this->g);
        $p2 = Point::mul($u2, $Q);
        $P = Point::add($p1, $p2);
        if ($P === Point::INFINITY) {
            return false;
        }
        /** @var Point $P */
        $x = $P->getX()->mod($this->n);
        return $x->compare($r) === 0;
    }

    public function hashMessage(string $msg): string
    {
        return hash('sha256', $msg);
    }

    public function publicKeyFromHex(string $hex): Point
    {
        return $this->parsePublicKey($hex);
    }

    private function deterministicK(BigInt $z, BigInt $d, ?BigInt $prevK = null): BigInt
    {
        $nHex = $this->n->toHex(64);
        $v = str_repeat("\x01", 32);
        $k = str_repeat("\x00", 32);
        $key = hex2bin($d->toHex(64));
        $msg = hex2bin($z->toHex(64));
        $k = hash_hmac('sha256', $v . "\x00" . $key . $msg, $k, true);
        $v = hash_hmac('sha256', $v, $k, true);
        $k = hash_hmac('sha256', $v . "\x01" . $key . $msg, $k, true);
        $v = hash_hmac('sha256', $v, $k, true);
        while (true) {
            $v = hash_hmac('sha256', $v, $k, true);
            $candidate = BigInt::fromHex(bin2hex($v));
            if ($candidate->compare(BigInt::one()) >= 0 && $candidate->compare($this->n->sub(BigInt::one())) <= 0) {
                return $candidate;
            }
            $k = hash_hmac('sha256', $v . "\x00", $k, true);
            $v = hash_hmac('sha256', $v, $k, true);
        }
    }

    private function parsePublicKey(string $hex): Point
    {
        $prefix = substr($hex, 0, 2);
        if ($prefix === '04') {
            $x = BigInt::fromHex(substr($hex, 2, 64));
            $y = BigInt::fromHex(substr($hex, 66));
            return new Point($this->curve, $x, $y, $this->n);
        }
        if ($prefix !== '02' && $prefix !== '03') {
            throw new \InvalidArgumentException('Invalid public key prefix');
        }
        $x = BigInt::fromHex(substr($hex, 2));
        $alpha = $x->pow(BigInt::fromDecimal('3'))->add(BigInt::fromHex(self::B))->mod($this->curve->getP());
        $pPlus1Div4 = $this->curve->getP()->add(BigInt::one())->div(BigInt::fromDecimal('4'));
        $beta = $alpha->powMod($pPlus1Div4, $this->curve->getP());
        $even = !$beta->isZero() && $beta->isEven();
        $useEven = ($prefix === '02');
        $y = ($even === $useEven) ? $beta : $this->curve->getP()->sub($beta);
        return new Point($this->curve, $x, $y, $this->n);
    }
}
