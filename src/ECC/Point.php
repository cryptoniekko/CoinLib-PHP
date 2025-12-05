<?php

declare(strict_types=1);

namespace CoinLib\ECC;

use CoinLib\Math\BigInt;
use CoinLib\Math\Mod;

class Point
{
    public const INFINITY = 'INF';

    private Curve $curve;
    private BigInt $x;
    private BigInt $y;
    private ?BigInt $order;

    public function __construct(Curve $curve, BigInt $x, BigInt $y, ?BigInt $order = null)
    {
        $this->curve = $curve;
        $this->x = $x;
        $this->y = $y;
        $this->order = $order;

        if (!$this->curve->contains($x, $y)) {
            throw new \InvalidArgumentException('Point not on curve');
        }
    }

    public function getX(): BigInt
    {
        return $this->x;
    }

    public function getY(): BigInt
    {
        return $this->y;
    }

    public function getCurve(): Curve
    {
        return $this->curve;
    }

    public function getOrder(): ?BigInt
    {
        return $this->order;
    }

    public static function add(Point|string $p1, Point|string $p2): Point|string
    {
        if ($p1 === self::INFINITY) {
            return $p2;
        }
        if ($p2 === self::INFINITY) {
            return $p1;
        }
        if ($p1->getCurve() !== $p2->getCurve()) {
            throw new \InvalidArgumentException('Points not on same curve');
        }
        $p = $p1->getCurve()->getP();

        if ($p1->getX()->compare($p2->getX()) === 0) {
            if ($p1->getY()->add($p2->getY())->mod($p)->compare(BigInt::zero()) === 0) {
                return self::INFINITY;
            }
            return self::double($p1);
        }

        $lambda = Mod::mul(
            $p2->getY()->sub($p1->getY()),
            $p2->getX()->sub($p1->getX())->invMod($p),
            $p
        );

        $x3 = Mod::sub(Mod::sub($lambda->pow(BigInt::fromDecimal('2')), $p1->getX(), $p), $p2->getX(), $p);
        $y3 = Mod::sub(Mod::mul($lambda, $p1->getX()->sub($x3), $p), $p1->getY(), $p);

        return new Point($p1->getCurve(), $x3, $y3, $p1->order);
    }

    public static function double(Point|string $p1): Point|string
    {
        if ($p1 === self::INFINITY) {
            return self::INFINITY;
        }
        $p = $p1->getCurve()->getP();
        $a = $p1->getCurve()->getA();

        $lambda = Mod::mul(
            $p1->getX()->pow(BigInt::fromDecimal('2'))->mul(BigInt::fromDecimal('3'))->add($a),
            $p1->getY()->mul(BigInt::fromDecimal('2'))->invMod($p),
            $p
        );

        $x3 = Mod::sub($lambda->pow(BigInt::fromDecimal('2')), $p1->getX()->mul(BigInt::fromDecimal('2')), $p);
        $y3 = Mod::sub(Mod::mul($lambda, $p1->getX()->sub($x3), $p), $p1->getY(), $p);

        return new Point($p1->getCurve(), $x3, $y3, $p1->order);
    }

    public static function mul(BigInt $k, Point $point): Point|string
    {
        if ($point === self::INFINITY) {
            return self::INFINITY;
        }

        $n = $point->order ? $k->mod($point->order) : $k;
        if ($n->isZero()) {
            return self::INFINITY;
        }

        $result = self::INFINITY;
        $addend = $point;
        $num = $n;
        while ($num->compare(BigInt::zero()) > 0) {
            if (!$num->isEven()) {
                $result = self::add($result, $addend);
            }
            $addend = self::double($addend);
            $num = $num->div(BigInt::fromDecimal('2'));
        }
        return $result;
    }
}
