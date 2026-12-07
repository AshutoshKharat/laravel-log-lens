<?php

namespace Ashtra\LogLens\Http\Controllers;

use Illuminate\Http\Response;
use Illuminate\Routing\Controller;

/** Serves the bundled JS/CSS so the page works under a strict CSP without publishing assets. */
class AssetController extends Controller
{
    private const TYPES = [
        'app.js' => 'text/javascript; charset=utf-8',
        'app.css' => 'text/css; charset=utf-8',
        'theme.js' => 'text/javascript; charset=utf-8',
        'favicon.svg' => 'image/svg+xml',
        'favicon-32.png' => 'image/png',
        'apple-touch-icon.png' => 'image/png',
    ];

    public function __invoke(string $asset): Response
    {
        abort_unless(isset(self::TYPES[$asset]), 404);

        $path = __DIR__.'/../../../resources/dist/'.$asset;

        return new Response((string) file_get_contents($path), 200, [
            'Content-Type' => self::TYPES[$asset],
            'Cache-Control' => 'private, max-age=31536000, immutable',
        ]);
    }

    public static function version(string $asset): string
    {
        return substr(md5((string) @filemtime(__DIR__.'/../../../resources/dist/'.$asset)), 0, 8);
    }
}
