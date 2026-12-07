<?php

namespace Ashtra\LogLens\Index;

final class Paginator
{
    public function __construct(private EntryReader $reader)
    {
    }

    /**
     * @param  array{0: int, 1: int}|null  $entries  entry numbers [from, to) from a date filter
     */
    public function page(
        LogIndex $index,
        string $logPath,
        int $page,
        int $perPage,
        ?string $level,
        bool $newestFirst = true,
        ?array $entries = null,
    ): array {
        [$from, $to] = $entries ?? [0, $index->count()];

        // With a level filter, positions are ranks in that level's list (binary search, no scan).
        if ($level === null) {
            $base = $from;
            $total = max(0, $to - $from);
        } else {
            $base = $index->levelRank($level, $from);
            $total = max(0, $index->levelRank($level, $to) - $base);
        }

        $lastPage = max(1, (int) ceil($total / $perPage));
        $offset = ($page - 1) * $perPage;

        $numbers = [];
        for ($i = 0; $i < $perPage; $i++) {
            $k = $offset + $i;
            if ($k >= $total) {
                break;
            }
            $position = $base + ($newestFirst ? $total - 1 - $k : $k);
            $numbers[] = $level === null ? $position : $index->entryNumberForLevel($level, $position);
        }

        return [
            'total' => $total,
            'page' => $page,
            'per_page' => $perPage,
            'last_page' => $lastPage,
            'entries' => $this->reader->read($index, $logPath, $numbers),
        ];
    }
}
