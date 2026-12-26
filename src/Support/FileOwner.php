<?php

declare(strict_types=1);

namespace FormSpamChecker\Support;

use InvalidArgumentException;

/**
 * Ownership handling for registry files written by bin/rejected-forms.
 *
 * A CLI run as root must not leave root-owned `0600` files that the site's
 * PHP-FPM user can no longer read: rewritten records keep their uid/gid/mode,
 * new files inherit the owner of the registry directory, and `--owner` overrides
 * both. chown()/chgrp() are POSIX-only and best-effort: on a platform without
 * them the calls are no-ops and the filesystem decides ownership (Windows).
 */
final class FileOwner
{
    public static function supported(): bool
    {
        return \function_exists('chown') && \function_exists('chgrp');
    }

    /**
     * Parse "user" or "user:group" (names or numeric ids).
     *
     *
     * @throws InvalidArgumentException  when the platform cannot change owners or the user/group is unknown
     * @return array{uid: int, gid: int}
     */
    public static function parse(string $spec): array
    {
        $spec = trim($spec);

        if ($spec === '') {
            throw new InvalidArgumentException('--owner expects user or user:group');
        }

        if (!self::supported() || !\function_exists('posix_getpwnam') || !\function_exists('posix_getgrnam')) {
            throw new InvalidArgumentException('--owner is supported on POSIX systems only');
        }

        $parts = explode(':', $spec, 2);
        $user = trim($parts[0]);
        $group = isset($parts[1]) ? trim($parts[1]) : '';

        if ($user === '') {
            throw new InvalidArgumentException('--owner: the user name is empty');
        }

        $account = ctype_digit($user) ? posix_getpwuid((int) $user) : posix_getpwnam($user);

        if ($account === false) {
            if (!ctype_digit($user)) {
                throw new InvalidArgumentException(\sprintf('unknown user "%s"', $user));
            }

            $uid = (int) $user;
            $defaultGid = null;
        } else {
            $uid = $account['uid'];
            $defaultGid = $account['gid'];
        }

        if ($group === '') {
            $gid = $defaultGid;
        } elseif (ctype_digit($group)) {
            $gid = (int) $group;
        } else {
            $entry = posix_getgrnam($group);

            if ($entry === false) {
                throw new InvalidArgumentException(\sprintf('unknown group "%s"', $group));
            }

            $gid = $entry['gid'];
        }

        if ($gid === null) {
            throw new InvalidArgumentException(\sprintf(
                '--owner=%s: user has no passwd entry; use user:group with a numeric group',
                $spec,
            ));
        }

        return ['uid' => $uid, 'gid' => $gid];
    }

    /**
     * Change owner and group of a path; best-effort, POSIX only.
     *
     * @param array{uid: int, gid: int}|null $owner
     */
    public static function apply(string $path, ?array $owner): void
    {
        if ($owner === null || !self::supported()) {
            return;
        }

        $ownerOk = @chown($path, $owner['uid']);
        $groupOk = @chgrp($path, $owner['gid']);

        if (!$ownerOk || !$groupOk) {
            error_log(\sprintf('[owner] cannot change ownership of %s to %d:%d', $path, $owner['uid'], $owner['gid']));
        }
    }

    /**
     * Owner, group and permission bits of an existing path.
     *
     * @return array{uid: int, gid: int, mode: int}|null
     */
    public static function stat(string $path): ?array
    {
        $stat = @stat($path);

        if (!\is_array($stat)) {
            return null;
        }

        return ['uid' => $stat['uid'], 'gid' => $stat['gid'], 'mode' => $stat['mode'] & 0777];
    }
}
