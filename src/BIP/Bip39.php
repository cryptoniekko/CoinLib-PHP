<?php

declare(strict_types=1);

namespace CoinLib\BIP;

class Bip39
{
    private array $wordlist;

    public function __construct(?array $wordlist = null)
    {
        $this->wordlist = $wordlist ?? $this->loadDefaultWordlist();
        if (count($this->wordlist) !== 2048) {
            throw new \RuntimeException('BIP39 wordlist must contain 2048 words. Replace wordlists/english.txt with the official list.');
        }
    }

    public function generateMnemonic(int $entropyBits = 128): string
    {
        if ($entropyBits % 32 !== 0 || $entropyBits < 128 || $entropyBits > 256) {
            throw new \InvalidArgumentException('Entropy must be between 128 and 256 bits and divisible by 32');
        }
        $entropy = random_bytes($entropyBits / 8);
        return $this->entropyToMnemonic($entropy);
    }

    public function entropyToMnemonic(string $entropy): string
    {
        $entropyBits = strlen($entropy) * 8;
        $checksumBits = $entropyBits / 32;
        $hash = hash('sha256', $entropy, true);
        $checksum = substr(bin2hex($hash), 0, $checksumBits / 4);
        $bits = $this->toBinaryString($entropy) . $this->hexToBinary($checksum);

        $chunks = str_split($bits, 11);
        $words = array_map(fn ($chunk) => $this->wordlist[bindec($chunk)], $chunks);
        return implode(' ', $words);
    }

    public function mnemonicToSeed(string $mnemonic, string $passphrase = ''): string
    {
        $salt = 'mnemonic' . $passphrase;
        // BIP-39 seed is 64 bytes; return hex-encoded 128 chars.
        $seedBin = hash_pbkdf2('sha512', $mnemonic, $salt, 2048, 64, true);
        return bin2hex($seedBin);
    }

    public function validate(string $mnemonic): bool
    {
        $words = preg_split('/\s+/', trim($mnemonic));
        if (count($words) % 3 !== 0) {
            return false;
        }
        foreach ($words as $w) {
            if (!in_array($w, $this->wordlist, true)) {
                return false;
            }
        }
        $bits = '';
        foreach ($words as $w) {
            $idx = array_search($w, $this->wordlist, true);
            $bits .= str_pad(decbin($idx), 11, '0', STR_PAD_LEFT);
        }
        $entropyBits = substr($bits, 0, (int) (floor(strlen($bits) / 33) * 32));
        $checksumBits = substr($bits, strlen($entropyBits));
        $entropy = $this->binaryToBytes($entropyBits);
        $hash = hash('sha256', $entropy, true);
        $expectedChecksum = substr($this->hexToBinary(bin2hex($hash)), 0, strlen($checksumBits));
        return hash_equals($expectedChecksum, $checksumBits);
    }

    private function loadDefaultWordlist(): array
    {
        $path = __DIR__ . '/wordlists/english.txt';
        if (!is_file($path)) {
            throw new \RuntimeException('Missing wordlist file: ' . $path);
        }
        $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
        return array_map(fn ($w) => trim($w), $lines);
    }

    private function toBinaryString(string $bytes): string
    {
        $bits = '';
        for ($i = 0; $i < strlen($bytes); $i++) {
            $bits .= str_pad(decbin(ord($bytes[$i])), 8, '0', STR_PAD_LEFT);
        }
        return $bits;
    }

    private function hexToBinary(string $hex): string
    {
        $bin = '';
        for ($i = 0; $i < strlen($hex); $i++) {
            $bin .= str_pad(decbin(hexdec($hex[$i])), 4, '0', STR_PAD_LEFT);
        }
        return $bin;
    }

    private function binaryToBytes(string $bits): string
    {
        $bytes = '';
        foreach (str_split($bits, 8) as $chunk) {
            $bytes .= chr(bindec($chunk));
        }
        return $bytes;
    }
}
