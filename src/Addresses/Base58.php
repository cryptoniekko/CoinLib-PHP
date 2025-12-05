<?php

declare(strict_types=1);

namespace CoinLib\Addresses;

use CoinLib\Math\BigInt;

class Base58
{
    private const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

    public static function encode(string $data): string
    {
        $num = BigInt::fromHex(bin2hex($data));
        $encoded = '';
        $zeroPrefix = 0;
        for ($i = 0; $i < strlen($data) && $data[$i] === "\0"; $i++) {
            $zeroPrefix++;
        }
        $base = strlen(self::ALPHABET);
        while ($num->compare(BigInt::zero()) > 0) {
            $div = $num->div(BigInt::fromDecimal((string)$base));
            $rem = $num->sub($div->mul(BigInt::fromDecimal((string)$base)));
            $encoded = self::ALPHABET[(int)$rem->toDecimal()] . $encoded;
            $num = $div;
        }
        return str_repeat('1', $zeroPrefix) . $encoded;
    }

    public static function decode(string $string): string
    {
        $base = strlen(self::ALPHABET);
        $num = BigInt::zero();
        for ($i = 0; $i < strlen($string); $i++) {
            $ch = $string[$i];
            $pos = strpos(self::ALPHABET, $ch);
            if ($pos === false) {
                throw new \InvalidArgumentException('Invalid Base58 character');
            }
            $num = $num->mul(BigInt::fromDecimal((string)$base))->add(BigInt::fromDecimal((string)$pos));
        }
        $hex = $num->toHex();
        if (strlen($hex) % 2 !== 0) {
            $hex = '0' . $hex;
        }
        $bin = hex2bin($hex) ?: '';
        $pad = 0;
        for ($i = 0; $i < strlen($string) && $string[$i] === '1'; $i++) {
            $pad++;
        }
        return str_repeat("\0", $pad) . $bin;
    }

    public static function checkEncode(string $payload): string
    {
        $checksum = substr(self::doubleSha256($payload), 0, 4);
        return self::encode($payload . $checksum);
    }

    public static function checkDecode(string $encoded): string
    {
        $raw = self::decode($encoded);
        if (strlen($raw) < 4) {
            throw new \InvalidArgumentException('Invalid Base58Check payload');
        }
        $payload = substr($raw, 0, -4);
        $checksum = substr($raw, -4);
        $expected = substr(self::doubleSha256($payload), 0, 4);
        if (!hash_equals($expected, $checksum)) {
            throw new \InvalidArgumentException('Checksum mismatch');
        }
        return $payload;
    }

    private static function doubleSha256(string $data): string
    {
        return hash('sha256', hash('sha256', $data, true), true);
    }
}
