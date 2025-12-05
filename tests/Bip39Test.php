<?php

declare(strict_types=1);

namespace CoinLib\Tests;

use CoinLib\BIP\Bip39;
use PHPUnit\Framework\TestCase;

class Bip39Test extends TestCase
{
    public function testEntropyToMnemonicAndSeed(): void
    {
        // Deterministic fake wordlist for testing (2048 entries)
        $wordlist = [];
        for ($i = 0; $i < 2048; $i++) {
            $wordlist[] = 'w' . str_pad((string)$i, 4, '0', STR_PAD_LEFT);
        }

        $bip39 = new Bip39($wordlist);
        $entropy = str_repeat("\x00", 16); // 128-bit zeros
        $mnemonic = $bip39->entropyToMnemonic($entropy);
        $this->assertCount(12, explode(' ', $mnemonic));
        $this->assertTrue($bip39->validate($mnemonic));

        $seed = $bip39->mnemonicToSeed($mnemonic, 'pass');
        $this->assertSame(128, strlen($seed)); // 64 bytes hex
    }
}
