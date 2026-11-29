<?php

namespace L5Swagger;

use OpenApi\Augmenter\Cleanup;
use OpenApi\Augmenter\Group;
use OpenApi\Specification;
use OpenApi\Specification\ComponentName;
use OpenApi\Utils\PipeInterface;

/**
 * Keeps the named security schemes from swagger-php's `Cleanup`.
 *
 * `Cleanup` removes a scheme nothing in the build references. A scheme the l5-swagger configuration
 * declares, or one its `security` setting names when that setting is added to the saved file after
 * the build, is wanted all the same. Runs in hybrid and spec mode, before `Cleanup`.
 *
 * @implements PipeInterface<Specification>
 */
class KeepSecuritySchemes implements PipeInterface
{
    /**
     * @param  list<string>  $schemes  The scheme names to keep.
     */
    public function __construct(private readonly array $schemes)
    {
    }

    /**
     * @param  Specification  $payload
     */
    public function __invoke(mixed $payload): mixed
    {
        foreach ($payload->securitySchemes as $scheme) {
            if (in_array(ComponentName::of($scheme), $this->schemes, true)) {
                $scheme->setMeta(Cleanup::class, false);
            }
        }

        return null;
    }

    public function group(): string|\BackedEnum
    {
        return Group::Reduce;
    }
}
