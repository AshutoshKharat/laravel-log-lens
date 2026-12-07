<?php

namespace Ashtra\LogLens\Index;

use Ashtra\LogLens\LogFile;
use Ashtra\LogLens\Secrets\SecretScanner;

final class IndexManager
{
    public function __construct(
        private string $root,
        private int $chunkSize,
        private int $blockSize = 1048576,
        private ?SecretScanner $secrets = null,
        private ?EntryParser $parser = null,
        private array $issueLevels = [],
    ) {
    }

    public function for(LogFile $file): LogIndex
    {
        return new LogIndex($file->path, $this->root.DIRECTORY_SEPARATOR.$file->id, $this->chunkSize, $this->blockSize, $this->secrets, $this->parser, $this->issueLevels);
    }

    public function forget(LogFile $file): void
    {
        $this->for($file)->destroy();
    }

    /** Delete indexes of log files that no longer exist. */
    public function prune(array $liveIds): void
    {
        foreach (glob($this->root.DIRECTORY_SEPARATOR.'*', GLOB_ONLYDIR) ?: [] as $dir) {
            $id = basename($dir);
            if (preg_match('/^[a-f0-9]{16}$/', $id) !== 1 || in_array($id, $liveIds, true)) {
                continue;
            }
            foreach (glob($dir.DIRECTORY_SEPARATOR.'*') ?: [] as $file) {
                @unlink($file);
            }
            @rmdir($dir);
        }
    }
}
