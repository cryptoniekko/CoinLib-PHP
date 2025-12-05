<?php

declare(strict_types=1);

namespace CoinLib\Addresses;

class Bech32
{
    private const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
    private const GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    private const BECH32_CONST = 1;
    private const BECH32M_CONST = 0x2bc830a3;

    public static function encodeSegwit(string $hrp, int $witver, string $witprog, bool $bech32m = false): string
    {
        $data = [$witver];
        $data = array_merge($data, self::convertBits(array_values(unpack('C*', $witprog)), 8, 5, true));
        $checksumConst = $bech32m ? self::BECH32M_CONST : self::BECH32_CONST;
        $combined = array_merge(self::hrpExpand($hrp), $data);
        $checksum = self::createChecksum($combined, $checksumConst);
        $payload = implode('', array_map(fn ($v) => self::CHARSET[$v], array_merge($data, $checksum)));
        return $hrp . '1' . $payload;
    }

    private static function hrpExpand(string $hrp): array
    {
        $chars = array_values(unpack('C*', $hrp));
        $res = [];
        foreach ($chars as $c) {
            $res[] = $c >> 5;
        }
        $res[] = 0;
        foreach ($chars as $c) {
            $res[] = $c & 31;
        }
        return $res;
    }

    private static function createChecksum(array $values, int $const): array
    {
        $polymod = self::polymod(array_merge($values, [0, 0, 0, 0, 0, 0])) ^ $const;
        $checksum = [];
        for ($i = 0; $i < 6; $i++) {
            $checksum[] = ($polymod >> 5 * (5 - $i)) & 31;
        }
        return $checksum;
    }

    private static function polymod(array $values): int
    {
        $chk = 1;
        foreach ($values as $v) {
            $b = $chk >> 25;
            $chk = (($chk & 0x1ffffff) << 5) ^ $v;
            for ($i = 0; $i < 5; $i++) {
                if (($b >> $i) & 1) {
                    $chk ^= self::GENERATOR[$i];
                }
            }
        }
        return $chk;
    }

    private static function convertBits(array $data, int $from, int $to, bool $pad): array
    {
        $acc = 0;
        $bits = 0;
        $ret = [];
        $maxv = (1 << $to) - 1;
        foreach ($data as $value) {
            if ($value < 0 || ($value >> $from) !== 0) {
                throw new \InvalidArgumentException('Invalid value for convertBits');
            }
            $acc = ($acc << $from) | $value;
            $bits += $from;
            while ($bits >= $to) {
                $bits -= $to;
                $ret[] = ($acc >> $bits) & $maxv;
            }
        }
        if ($pad) {
            if ($bits > 0) {
                $ret[] = ($acc << ($to - $bits)) & $maxv;
            }
        } elseif ($bits >= $from || ((($acc << ($to - $bits)) & $maxv) !== 0)) {
            throw new \InvalidArgumentException('Invalid padding');
        }
        return $ret;
    }
}
