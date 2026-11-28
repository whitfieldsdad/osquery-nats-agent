SELECT
    p.pid,
    p.parent AS ppid,
    --p.upid,
    --p.uppid,
    p."name",
    p."path",
    CASE 
        WHEN p.on_disk = 1 THEN 'yes'
        WHEN p.on_disk = 0 THEN 'no'
        ELSE 'unknown'
    END AS on_disk,
    p.virtual_process,
    p."cmdline" AS command_line,
    --p."state",
    p."cwd",
    p."start_time",
    p."uid",
    p.gid,
    p.euid,
    p.egid,
    p.suid,
    p.sgid,
    h.md5,
    h.sha1,
    h.sha256
FROM processes p
JOIN "hash" h ON p.path = h.path;
