<?php

declare(strict_types=1);

namespace CoinLib\Addresses;

use CoinLib\Wallet\PublicKey;

class AddressFactory
{
    public static function p2pkh(PublicKey $pub, int $version = 0x00): string
    {
        $hash160 = self::hash160(hex2bin($pub->toHex()));
        return Base58::checkEncode(chr($version) . $hash160);
    }

    public static function p2shP2wpkh(PublicKey $pub, int $version = 0x05): string
    {
        $prog = "\x00" . chr(20) . self::hash160(hex2bin($pub->toHex()));
        $redeemHash = self::hash160($prog);
        return Base58::checkEncode(chr($version) . $redeemHash);
    }

    public static function bech32(PublicKey $pub, string $hrp = 'bc'): string
    {
        $prog = self::hash160(hex2bin($pub->toHex()));
        return Bech32::encodeSegwit($hrp, 0, $prog, false);
    }

    private static function hash160(string $data): string
    {
        return hash('ripemd160', hash('sha256', $data, true), true);
    }
}
