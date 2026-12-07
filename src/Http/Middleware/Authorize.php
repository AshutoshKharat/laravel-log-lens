<?php

namespace Ashtra\LogLens\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\RateLimiter;
use Ashtra\LogLens\Audit\AuditLog;
use Symfony\Component\HttpFoundation\Response;

/** Checks the "viewLogLens" gate and adds strict security headers. */
class Authorize
{
    private const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        ."connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

    public function handle(Request $request, Closure $next): Response
    {
        if (! Gate::allows('viewLogLens')) {
            // Denied attempts belong in the audit trail, capped per client so a flood
            // of requests cannot fill the disk.
            $key = 'log-lens-denied:'.($request->user()?->getAuthIdentifier() ?? '').'|'.$request->ip();
            if (RateLimiter::attempt($key, 10, fn () => true, 60)) {
                app(AuditLog::class)->record('access_denied', ['method' => $request->method(), 'path' => mb_substr($request->path(), 0, 200)], $request);
            }
            abort(403);
        }

        /** @var Response $response */
        $response = $next($request);

        $headers = $response->headers;
        // Don't advertise the PHP version (found by ZAP). The real fix is expose_php=Off on the server.
        $headers->remove('X-Powered-By');
        if (! headers_sent()) {
            header_remove('X-Powered-By');
        }
        $headers->set('Content-Security-Policy', self::CSP);
        $headers->set('X-Content-Type-Options', 'nosniff');
        $headers->set('X-Frame-Options', 'DENY');
        $headers->set('Referrer-Policy', 'no-referrer');
        $headers->set('X-Robots-Tag', 'noindex, nofollow');
        if (! $headers->has('Cache-Control') || ! str_contains((string) $headers->get('Cache-Control'), 'immutable')) {
            $headers->set('Cache-Control', 'no-store, private');
        }

        return $response;
    }
}
