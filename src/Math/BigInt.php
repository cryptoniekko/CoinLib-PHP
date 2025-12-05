<?php

declare(strict_types=1);

namespace CoinLib\Math;

/**
 * Lightweight bigint wrapper supporting GMP or BCMath backends.
 */
class BigInt
{
    private string $value; // decimal string
    private static ?string $backend = null;

    private function __construct(string $decimal)
    {
        $this->value = $decimal;
    }

    public static function backend(): string
    {
        if (self::$backend !== null) {
            return self::$backend;
        }
        if (extension_loaded('gmp')) {
            return self::$backend = 'gmp';
        }
        if (extension_loaded('bcmath')) {
            return self::$backend = 'bcmath';
        }
        throw new \RuntimeException('GMP or BCMath extension required');
    }

    public static function fromDecimal(string $decimal): self
    {
        return new self(self::normalize($decimal));
    }

    public static function fromHex(string $hex): self
    {
        $hex = ltrim(strtolower($hex), '0x');
        if ($hex === '') {
            return new self('0');
        }
        return new self(self::hexToDec($hex));
    }

    public static function fromBinary(string $bin): self
    {
        $hex = bin2hex($bin);
        return self::fromHex($hex);
    }

    public static function randomBelow(self $max): self
    {
        $len = strlen($max->toHex());
        do {
            $bytes = random_bytes((int) ceil($len / 2));
            $candidate = self::fromHex(bin2hex($bytes));
        } while ($candidate->isZero() || $candidate->compare($max) >= 0);
        return $candidate;
    }

    public function add(self $other): self
    {
        if (self::backend() === 'gmp') {
            return new self(gmp_strval(gmp_add($this->value, $other->value)));
        }
        return new self(bcadd($this->value, $other->value, 0));
    }

    public function sub(self $other): self
    {
        if (self::backend() === 'gmp') {
            return new self(gmp_strval(gmp_sub($this->value, $other->value)));
        }
        return new self(bcsub($this->value, $other->value, 0));
    }

    public function mul(self $other): self
    {
        if (self::backend() === 'gmp') {
            return new self(gmp_strval(gmp_mul($this->value, $other->value)));
        }
        return new self(bcmul($this->value, $other->value, 0));
    }

    public function div(self $other): self
    {
        if ($other->isZero()) {
            throw new \DivisionByZeroError('Division by zero');
        }
        if (self::backend() === 'gmp') {
            return new self(gmp_strval(gmp_div_q($this->value, $other->value)));
        }
        return new self(bcdiv($this->value, $other->value, 0));
    }

    public function mod(self $mod): self
    {
        if (self::backend() === 'gmp') {
            $r = gmp_mod($this->value, $mod->value);
            if (gmp_cmp($r, 0) < 0) {
                $r = gmp_add($r, $mod->value);
            }
            return new self(gmp_strval($r));
        }
        $r = bcmod($this->value, $mod->value);
        if (bccomp($r, '0', 0) < 0) {
            $r = bcadd($r, $mod->value, 0);
        }
        return new self($r);
    }

    public function pow(self $exp): self
    {
        if (self::backend() === 'gmp') {
            return new self(gmp_strval(gmp_pow($this->value, (int)$exp->value)));
        }
        return new self(bcpow($this->value, $exp->value, 0));
    }

    public function powMod(self $exp, self $mod): self
    {
        if (self::backend() === 'gmp') {
            return new self(gmp_strval(gmp_powm($this->value, $exp->value, $mod->value)));
        }
        return new self(bcpowmod($this->value, $exp->value, $mod->value, 0));
    }

    public function invMod(self $mod): self
    {
        if (self::backend() === 'gmp') {
            $inv = gmp_invert($this->value, $mod->value);
            if ($inv === false) {
                throw new \RuntimeException('Inverse does not exist');
            }
            return new self(gmp_strval($inv));
        }
        // Extended Euclidean algorithm for BCMath
        $a = $this->value;
        $m = $mod->value;
        $m0 = $m; $x0 = '0'; $x1 = '1';
        if ($m === '1') {
            return new self('0');
        }
        while (bccomp($a, '1', 0) > 0) {
            $q = bcdiv($a, $m, 0);
            [$a, $m] = [$m, bcmod($a, $m)];
            [$x0, $x1] = [$x1, bcsub($x0, bcmul($q, $x1, 0), 0)];
        }
        if (bccomp($x1, '0', 0) < 0) {
            $x1 = bcadd($x1, $m0, 0);
        }
        return new self($x1);
    }

    public function negate(): self
    {
        return new self($this->isZero() ? '0' : (self::backend() === 'gmp' ? gmp_strval(gmp_neg($this->value)) : bcsub('0', $this->value, 0)));
    }

    public function compare(self $other): int
    {
        if (self::backend() === 'gmp') {
            return gmp_cmp($this->value, $other->value);
        }
        return bccomp($this->value, $other->value, 0);
    }

    public function isZero(): bool
    {
        return $this->compare(new self('0')) === 0;
    }

    public function isEven(): bool
    {
        if (self::backend() === 'gmp') {
            return gmp_intval(gmp_mod($this->value, 2)) === 0;
        }
        return bccomp(bcmod($this->value, '2', 0), '0', 0) === 0;
    }

    public function toDecimal(): string
    {
        return $this->value;
    }

    public function toHex(int $pad = 0): string
    {
        $hex = self::decToHex($this->value);
        if ($pad > 0) {
            $hex = str_pad($hex, $pad, '0', STR_PAD_LEFT);
        }
        return $hex;
    }

    public function toBinary(int $padBytes = 0): string
    {
        $bin = hex2bin($this->toHex($padBytes > 0 ? $padBytes * 2 : 0));
        return $bin === false ? '' : $bin;
    }

    public static function one(): self
    {
        return new self('1');
    }

    public static function zero(): self
    {
        return new self('0');
    }

    private static function normalize(string $decimal): string
    {
        $decimal = ltrim($decimal, '+');
        if ($decimal === '' || $decimal === '-') {
            return '0';
        }
        return $decimal;
    }

    private static function hexToDec(string $hex): string
    {
        if (self::backend() === 'gmp') {
            return gmp_strval(gmp_init($hex, 16));
        }
        $dec = '0';
        $len = strlen($hex);
        for ($i = 0; $i < $len; $i++) {
            $dec = bcadd(bcmul($dec, '16', 0), (string) hexdec($hex[$i]), 0);
        }
        return $dec;
    }

    private static function decToHex(string $dec): string
    {
        if (self::backend() === 'gmp') {
            return gmp_strval(gmp_init($dec, 10), 16);
        }
        $hex = '';
        $number = $dec;
        while (bccomp($number, '0', 0) > 0) {
            $rem = bcmod($number, '16', 0);
            $hex = dechex((int)$rem) . $hex;
            $number = bcdiv($number, '16', 0);
        }
        return $hex === '' ? '0' : $hex;
    }
}
