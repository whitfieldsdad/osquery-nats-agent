SELECT
    p."path",
    h.md5,
    h.sha1,
    h.sha256
FROM processes p
JOIN "hash" h ON f.path = h.path
GROUP BY p."path", h.md5, h.sha1, h.sha256
ORDER BY p."path";