<?php

namespace Ashtra\LogLens\Index;

use RuntimeException;

/** An index file is gone: another request is rebuilding the index. Ask again in a moment. */
final class IndexMissing extends RuntimeException
{
}
