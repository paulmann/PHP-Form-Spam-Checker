<?php

declare(strict_types=1);

namespace FormSpamChecker\Support;

/**
 * Filesystem accessibility probe used by bin/spam-doctor.
 *
 * Checks a directory or file the guard will use: whether it exists, the
 * nearest existing ancestor when it does not, the owner/group/mode of that
 * node and whether it can be read and written — by the current process or, on
 * POSIX with `--user`, by the PHP-FPM user the site runs as.
 */
final class PathAccess
{
    /**
     * @return array{
     *     kind: string, path: string, type: string, exists: bool, checked_path: string,
     *     owner: string, group: string, mode: string,
     *     readable: bool, writable: bool, ok: bool, message: string
     * }
     */
    public static function check(string $kind, string $path, string $type, ?string $user = null): array
    {
        $path = rtrim($path, '/\\');
        $exists = $type === 'file' ? is_file($path) : is_dir($path);

        if (($type === 'file' && is_dir($path)) || ($type === 'dir' && is_file($path))) {
            return [
                'kind' => $kind,
                'path' => $path,
                'type' => $type,
                'exists' => true,
                'checked_path' => $path,
                'owner' => (string) @fileowner($path),
                'group' => (string) @filegroup($path),
                'mode' => \sprintf('%04o', ((int) @fileperms($path)) & 0777),
                'readable' => false,
                'writable' => false,
                'ok' => false,
                'message' => $type === 'file' ? 'is a directory, expected a file' : 'is a file, expected a directory',
            ];
        }

        $probe = $path;
        while (!file_exists($probe)) {
            $parent = \dirname($probe);
            if ($parent === $probe) {
                break;
            }
            $probe = $parent;
        }

        if (!$exists && !is_dir($probe)) {
            return [
                'kind' => $kind,
                'path' => $path,
                'type' => $type,
                'exists' => false,
                'checked_path' => $probe,
                'owner' => (string) @fileowner($probe),
                'group' => (string) @filegroup($probe),
                'mode' => \sprintf('%04o', ((int) @fileperms($probe)) & 0777),
                'readable' => false,
                'writable' => false,
                'ok' => false,
                'message' => 'cannot be created: ' . $probe . ' is not a directory',
            ];
        }

        $stat = @stat($probe);
        $ownerId = \is_array($stat) ? $stat['uid'] : 0;
        $groupId = \is_array($stat) ? $stat['gid'] : 0;
        $mode = \is_array($stat) ? ($stat['mode'] & 0777) : 0;

        $who = $user ?? 'the current process';
        $target = $user !== null ? self::target($user) : null;

        if ($user !== null && $target === null) {
            return [
                'kind' => $kind,
                'path' => $path,
                'type' => $type,
                'exists' => $exists,
                'checked_path' => $probe,
                'owner' => self::name($ownerId, true),
                'group' => self::name($groupId, false),
                'mode' => \sprintf('%04o', $mode),
                'readable' => false,
                'writable' => false,
                'ok' => false,
                'message' => 'cannot resolve user "' . $user . '"',
            ];
        }

        if ($target !== null) {
            $readable = self::allowed($stat, $mode, $target, 4);
            $writable = self::allowed($stat, $mode, $target, 2);
            if ($type === 'dir' || is_dir($probe)) {
                $readable = $readable && self::allowed($stat, $mode, $target, 1);
            }
        } else {
            $readable = is_readable($probe);
            $writable = is_writable($probe);
        }

        $ok = $readable && $writable;
        $message = '';

        if ($exists) {
            if (!$ok) {
                $parts = [];
                if (!$readable) {
                    $parts[] = 'not readable';
                }
                if (!$writable) {
                    $parts[] = 'not writable';
                }
                $message = implode(', ', $parts) . ' by ' . $who;
            }
        } elseif ($ok) {
            $message = 'will be created (parent ' . $probe . ' is writable)';
        } else {
            $message = 'missing and its parent ' . $probe . ' is not writable by ' . $who;
        }

        return [
            'kind' => $kind,
            'path' => $path,
            'type' => $type,
            'exists' => $exists,
            'checked_path' => $probe,
            'owner' => self::name($ownerId, true),
            'group' => self::name($groupId, false),
            'mode' => \sprintf('%04o', $mode),
            'readable' => $readable,
            'writable' => $writable,
            'ok' => $ok,
            'message' => $message,
        ];
    }

    /**
     * Resolve a POSIX user name (or numeric uid) to its uid and groups.
     *
     * @return array{uid: int, gid: int, groups: list<int>}|null null when POSIX user lookup is unavailable
     */
    public static function target(string $user): ?array
    {
        if (!\function_exists('posix_getpwnam')) {
            return null;
        }

        $account = posix_getpwnam($user);

        if (!\is_array($account)) {
            return null;
        }

        $uid = $account['uid'];
        $gid = $account['gid'];
        $groups = [$gid];

        if (\function_exists('posix_getgrouplist')) {
            /** @var mixed $list */
            $list = posix_getgrouplist($user, $gid);
            if (\is_array($list)) {
                /** @var mixed $group */
                foreach ($list as $group) {
                    if (\is_int($group)) {
                        $groups[] = $group;
                    }
                }
            }
        }

        return ['uid' => $uid, 'gid' => $gid, 'groups' => array_values(array_unique($groups))];
    }

    /**
     * Whether a POSIX user exists (for early validation).
     */
    public static function userExists(string $user): bool
    {
        if (!\function_exists('posix_getpwnam')) {
            return false;
        }

        return \is_array(posix_getpwnam($user));
    }

    /**
     * @param array<int|string, mixed>|false                    $stat
     * @param array{uid: int, gid: int, groups: list<int>}|null $target
     */
    private static function allowed(array|false $stat, int $mode, ?array $target, int $bit): bool
    {
        if ($target === null) {
            return false;
        }

        // root bypasses permission bits (read-only mounts are out of scope here).
        if ($target['uid'] === 0) {
            return true;
        }

        if (!\is_array($stat)) {
            return false;
        }

        $ownerId = $stat['uid'] ?? null;
        $groupId = $stat['gid'] ?? null;

        if (!\is_int($ownerId) || !\is_int($groupId)) {
            return false;
        }

        if ($target['uid'] === $ownerId) {
            $bits = ($mode >> 6) & 7;
        } elseif (\in_array($groupId, $target['groups'], true)) {
            $bits = ($mode >> 3) & 7;
        } else {
            $bits = $mode & 7;
        }

        return ($bits & $bit) !== 0;
    }

    private static function name(int $id, bool $user): string
    {
        if ($user && \function_exists('posix_getpwuid')) {
            $entry = posix_getpwuid($id);
            if (\is_array($entry)) {
                return $entry['name'];
            }
        }

        if (!$user && \function_exists('posix_getgrgid')) {
            $entry = posix_getgrgid($id);
            if (\is_array($entry)) {
                return $entry['name'];
            }
        }

        return (string) $id;
    }
}
