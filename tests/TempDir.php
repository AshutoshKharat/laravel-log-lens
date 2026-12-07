<?php

namespace Ashtra\LogLens\Tests;

trait TempDir
{
    protected string $tmp;

    protected function makeTempDir(): string
    {
        $this->tmp = sys_get_temp_dir().'/log-lens-test-'.bin2hex(random_bytes(6));
        mkdir($this->tmp.'/logs', 0755, true);
        mkdir($this->tmp.'/index', 0755, true);

        return $this->tmp;
    }

    protected function removeTempDir(): void
    {
        if (! isset($this->tmp) || ! is_dir($this->tmp)) {
            return;
        }
        $it = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($this->tmp, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST,
        );
        foreach ($it as $f) {
            $f->isDir() && ! $f->isLink() ? rmdir($f->getPathname()) : unlink($f->getPathname());
        }
        rmdir($this->tmp);
    }

    protected static function line(int $i, string $level = 'ERROR', string $message = '', string $extra = ''): string
    {
        $ts = date('Y-m-d H:i:s', 1_700_000_000 + $i);

        return "[{$ts}] local.{$level}: ".($message !== '' ? $message : "message {$i}")."\n".$extra;
    }
}
