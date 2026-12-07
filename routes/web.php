<?php

use Illuminate\Support\Facades\Route;
use Ashtra\LogLens\Http\Controllers\AssetController;
use Ashtra\LogLens\Http\Controllers\LogLensController;

Route::get('/', [LogLensController::class, 'page'])->name('page');
Route::get('assets/{asset}', AssetController::class)->where('asset', '(app\.(js|css)|theme\.js|favicon\.svg|favicon-32\.png|apple-touch-icon\.png)')->name('asset');

Route::middleware('throttle:'.config('log-lens.throttle', '120,1'))
    ->prefix('api')
    ->where(['file' => '[a-f0-9]{16}'])
    ->group(function () {
        Route::get('files', [LogLensController::class, 'files'])->name('files');
        Route::get('files/{file}/entries', [LogLensController::class, 'entries'])->name('entries');
        Route::get('files/{file}/entries/{n}', [LogLensController::class, 'entry'])->whereNumber('n')->name('entry');
        Route::get('files/{file}/issues', [LogLensController::class, 'issues'])->name('issues');
        Route::get('files/{file}/issues/{key}', [LogLensController::class, 'issue'])->where('key', '[a-f0-9]{16}')->name('issue');
        Route::post('files/{file}/issues/{key}/status', [LogLensController::class, 'issueStatus'])->where('key', '[a-f0-9]{16}')->name('issue.status');
        Route::get('files/{file}/timeline', [LogLensController::class, 'timeline'])->name('timeline');
        Route::get('files/{file}/secrets', [LogLensController::class, 'secrets'])->name('secrets');
        Route::get('files/{file}/search/count', [LogLensController::class, 'searchCount'])->name('search.count');
        Route::get('files/{file}/search', [LogLensController::class, 'search'])->name('search');
        Route::get('files/{file}/download', [LogLensController::class, 'download'])->name('download');
        Route::delete('files/{file}', [LogLensController::class, 'destroy'])->name('destroy');
    });
