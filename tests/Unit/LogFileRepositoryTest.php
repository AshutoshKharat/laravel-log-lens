<?php

namespace Ashtra\LogLens\Tests\Unit;

use Ashtra\LogLens\LogFileRepository;
use Ashtra\LogLens\Tests\TempDir;
use PHPUnit\Framework\TestCase;

class LogFileRepositoryTest extends TestCase
{
    use TempDir;

    protected function setUp(): void
    {
        $this->makeTempDir();
    }

    protected function tearDown(): void
    {
        $this->removeTempDir();
    }

    public function test_lists_only_allowed_extensions_inside_the_folder(): void
    {
        file_put_contents($this->tmp.'/logs/laravel.log', 'a');
        file_put_contents($this->tmp.'/logs/secret.env', 'a');
        mkdir($this->tmp.'/logs/sub');
        file_put_contents($this->tmp.'/logs/sub/worker.LOG', 'a');
        file_put_contents($this->tmp.'/outside.log', 'a');
        symlink($this->tmp.'/outside.log', $this->tmp.'/logs/link.log');

        $names = array_map(fn ($f) => $f->name, (new LogFileRepository([$this->tmp.'/logs'], ['log']))->all());
        sort($names);

        $this->assertSame(['laravel.log', 'sub/worker.LOG'], $names);
    }

    public function test_find_rejects_anything_but_known_ids(): void
    {
        file_put_contents($this->tmp.'/logs/laravel.log', 'a');
        $repo = new LogFileRepository([$this->tmp.'/logs'], ['log']);
        $id = array_key_first($repo->all());

        $this->assertSame('laravel.log', $repo->find($id)->name);
        $this->assertNull($repo->find('../../etc/passwd'));
        $this->assertNull($repo->find('laravel.log'));
        $this->assertNull($repo->find(str_repeat('0', 16)));
    }

    public function test_missing_folder_is_ignored(): void
    {
        $this->assertSame([], (new LogFileRepository([$this->tmp.'/nope'], ['log']))->all());
    }
}
