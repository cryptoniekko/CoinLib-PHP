<?php

declare(strict_types=1);

namespace CoinLib\BIP;

class Bip44
{
    public static function path(int $coinType = 0, int $account = 0, int $change = 0, int $index = 0): string
    {
        return sprintf("m/44'/%d'/%d'/%d/%d", $coinType, $account, $change, $index);
    }
}
