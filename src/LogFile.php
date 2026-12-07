<?php

namespace Ashtra\LogLens;

final class LogFile
{
    public function __construct(
        public string $id,
        public string $path,
        public string $name,
        public int $size,
        public int $modifiedAt,
    ) {
    }

    /** Public view of the file. Never exposes the absolute path. */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'name' => mb_scrub($this->name, 'UTF-8'),
            'size' => $this->size,
            'modified_at' => $this->modifiedAt,
        ];
    }
}
