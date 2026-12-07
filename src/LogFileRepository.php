<?php

namespace Ashtra\LogLens;

use FilesystemIterator;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use UnexpectedValueException;

/**
 * Lists log files inside the configured folders.
 *
 * Files are addressed by an opaque id (hash of the real path). User input is
 * never used to build a path, so path traversal is not possible.
 */
final class LogFileRepository
{
    private const MAX_DEPTH = 3;

    /**
     * @param  string[]  $paths
     * @param  string[]  $extensions
     */
    public function __construct(private array $paths, private array $extensions)
    {
        $this->extensions = array_map('strtolower', $extensions);
    }

    /** @return array<string, LogFile> newest first, keyed by id */
    public function all(): array
    {
        $files = [];

        foreach ($this->paths as $dir) {
            $root = realpath((string) $dir);
            if ($root === false || ! is_dir($root)) {
                continue;
            }

            try {
                $iterator = new RecursiveIteratorIterator(
                    new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
                    RecursiveIteratorIterator::LEAVES_ONLY,
                    RecursiveIteratorIterator::CATCH_GET_CHILD,
                );
                $iterator->setMaxDepth(self::MAX_DEPTH);
            } catch (UnexpectedValueException) {
                continue;
            }

            foreach ($iterator as $info) {
                /** @var \SplFileInfo $info */
                if (! $info->isFile() || ! in_array(strtolower($info->getExtension()), $this->extensions, true)) {
                    continue;
                }

                $real = $info->getRealPath();
                // Symlinks pointing outside the log folder are ignored.
                if ($real === false || ! str_starts_with($real, $root.DIRECTORY_SEPARATOR) || ! is_readable($real)) {
                    continue;
                }

                $id = self::idFor($real);
                $files[$id] = new LogFile(
                    $id,
                    $real,
                    str_replace(DIRECTORY_SEPARATOR, '/', substr($real, strlen($root) + 1)),
                    (int) $info->getSize(),
                    (int) $info->getMTime(),
                );
            }
        }

        uasort($files, fn (LogFile $a, LogFile $b) => [$b->modifiedAt, $a->name] <=> [$a->modifiedAt, $b->name]);

        return $files;
    }

    public function find(string $id): ?LogFile
    {
        if (preg_match('/^[a-f0-9]{16}$/', $id) !== 1) {
            return null;
        }

        return $this->all()[$id] ?? null;
    }

    public static function idFor(string $realPath): string
    {
        return substr(hash('sha256', $realPath), 0, 16);
    }
}
