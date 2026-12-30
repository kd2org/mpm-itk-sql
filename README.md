# Apache2 ITK-SQL

This is a version of mpm-itk that adds the ability to get the configuration from a database (with `mod_dbd`), and also to configure the document root.

This repository is a fork based on the repo from [Debian](https://salsa.debian.org/salvage-team/mpm-itk).

This replaces the ITK module, you can't have this one and the original one at the same time.

## Description

apache2-mpm-itk (just mpm-itk for short) is an MPM (Multi-Processing Module) for the Apache web server. mpm-itk allows you to run each of your vhost under a separate uid and gid—in short, the scripts and configuration files for one vhost no longer have to be readable for all the other vhosts.

mpm-itk is based on the traditional prefork MPM, which means it's non-threaded; in short, this means you can run non-thread-aware code (like many PHP extensions) without problems. On the other hand, you lose out to any performance benefit you'd get with threads, of course; you'd have to decide for yourself if that's worth it or not. You will also take an additional performance hit over prefork, since there's an extra fork per request.

## Installation

```
sudo apt install libaprutil1-dbd-mysql
./builddeb.sh
sudo apt install ./libapache2-mpm-itk-sql_*.deb
sudo a2enmod dbd
sudo a2enmod mpm_itk
sudo apache2ctl restart
```

## Configuration

`MaxClientsVHost` can only be set inside a VirtualHost directive. All others can be set wherever you'd like in the Apache configuration, except in `.htaccess`.

The new configuration settings over the prefork MPM are:

### ITKConfigSQL "query"

This is a SQL query that can return the following columns:

* `uid`: a numeric user ID (same as `AssignUserID #1234 #1234`)
* `gid`: a numeric group ID
* `user`: a user name (same as `AssignUserID username groupname`)
* `group`: a group name
* `DocumentRoot`: a path to the document root for this virtual host
* `NiceValue`

If some columns are missing from the result, the module falls back to the configured directives. For example if the SQL result doesn't return `group` nor `gid`, the value of `AssignGroupIDExpr` or `AssignUserID` is used.

If the SQL query returned no result, a 404 error is raised.

If the query failed (eg. server timeout), a 503 error is raised.

Use `ErrorDocument` to set a custom error page.

The SQL query may contain specific parameters as `%s` (see `ITKConfigParam`). Each parameter is an emulated statement parameter.

The `DocumentRoot` column must be an absolute, normalized path: no `//`, `.` or `..` components, no backslashes, and never `/` itself. A value that fails these checks is refused with a 500 error, so a bad value in the database cannot direct requests outside the intended tree. For extra defence in depth you should also set `ITKConfigDocrootPrefix` to restrict the root to a fixed directory (see below).

The DB-provided document root is applied in `translate_name` at `APR_HOOK_REALLY_FIRST`, so it takes effect for tenant hosts before `Alias`, `UserDir` and server-level rewrites run. Proxied requests (and URIs that do not start with `/`) are left to `mod_proxy` and the other translators untouched.

Example:

```
ITKConfigSQL "SELECT \
	id + 5000 AS uid, \
	id + 5000 AS gid, \
	10 AS NiceValue, \
	CONCAT('/var/www/users/', MD5(id)) AS DocumentRoot
	FROM (SELECT %s AS server_name) AS req \
	INNER JOIN users \
		ON LOCATE('.', req.server_name) > 0 \
		AND domain = SUBSTRING(req.server_name, LOCATE('.', req.server_name) + 1) \
		AND subdomain = SUBSTRING_INDEX(req.server_name, '.', 1)
	LIMIT 1;"
```

This example will set the uid, gid, DocumentRoot and NiceValue directives if a user is found, matching the domain (eg. `example.org`) and subdomain.

If you are using this directive, you need to have `mod_dbd` installed and enabled, and you also need to configure it. Here is an example:

```
DBDriver mysql
DBDParams host=localhost,dbname=test,user=me,pass=secret
```

Make sure you create a custom read-only user, that can only access the tables and columns you need.

If you are using mysql and want to set a timeout, you can use this:

```

# MySQL 5.7.8+ max_execution_time (milliseconds, applies to read-only SELECTs)
# MariaDB max_statement_time (seconds)
DBDInitSQL "SET SESSION max_execution_time = 1000; SET SESSION max_statement_time = 1;"
```

### ITKConfigParam N "expr"

This is used to specify additional parameters in the SQL query.

Example for the `ITKConfigSQL` example above:

```
ITKConfigParam 1 "%{SERVER_NAME}"
```

`%{SERVER_NAME}` is the cleaned-up version of `%{HTTP_HOST}` when [UseCanonicalName](https://httpd.apache.org/docs/trunk/en/mod/core.html#usecanonicalname) is set to "Off" (default). It doesn't have the port and is in lower case. It is recommended to use it.

### ITKConfigDocrootPrefix

Defence in depth: a `DocumentRoot` returned by `ITKConfigSQL` must equal this absolute path or live below it. If the database were ever written to by something less trusted, this stops a crafted value from mapping requests outside your tenant tree.

```
ITKConfigDocrootPrefix /var/www/tenants
```

The prefix itself is not validated against the filesystem at startup; it is only used as a string prefix at request time. If it is not set, any absolute, normalized path is accepted.

### AssignUserID

Takes two parameters, uid and gid (or really, user name and group name; use `#<uid>` if you want to specify a raw uid).

Specifies what uid and gid the vhost will run as (after parsing the request etc., of course).

Note that if you do not assign a user ID, the default one from Apache will be used.

### AssignUserIDExpr, AssignGroupIDExpr

(Apache 2.4 or newer only)

Like `AssignUserID`, but takes in an Apache expression to dynamically choose user or group.

They are quite powerful, although how to use them is perhaps nonobvious. The easiest way to use them is by combining with mod_rewrite, for instance like this:

```
RewriteEngine on
RewriteRule /~([a-z]+)/ - [E=ITKUID:$1]
AssignUserIDExpr %{reqenv:ITKUID}
```

This will cause e.g. /~sesse/foo to be run as the user `sesse`. Note that uid 0 (root) can never be assigned — mpm-itk refuses any uid/gid below 1.

### MaxClientsVHost

A separate `MaxClients` for the vhost block.

This can be useful if, say, half of your vhosts depend on some NFS server; if the NFS server goes down, you do not want the children waiting forever on NFS to take the non-NFS-dependent hosts down. This can thus act as a safety measure, giving “server too busy” on the NFS-dependent vhosts while keeping the other ones happily running.

(Of course, you could use it to simply keep one site from eating way too much resources, but there are probably better ways of doing that.)

Note that this applies to the VirtualHost block, not per each hostname. So if your block has a ServerAlias directive, all the hosts resolved by that alias will share the same limit.

### NiceValue

Lets you nice some requests down, to give them less CPU time.

This is limited to 0. You can't have a negative value.

### EnableCapabilities

(Apache 2.4 or newer only)

**Enabled by default**

Drop most root capabilities in the parent process, and instead run as the user given by the User/Group directives with some extra capabilities (in particular setuid). Somewhat more secure (especially when coupled with LimitUIDRange above), but can cause problems when serving from filesystems that do not honor capabilities, such as NFS.

### LimitUIDRange, LimitGIDRange

(Apache 2.4 or newer only)

Restrict setuid() and setgid() calls to a given range, possibly increasing security somewhat.

Note that this requires seccomp v2 (Linux 3.5.0 or newer). Also, due to technical reasons, setgroups() is not restricted, so a rogue process can still get any group it might want. Still, performing a successful attack will be somewhat trickier than otherwise.

Example: `LimitUIDRange 1000 2000` to allow only uids from 1000 to 2000, inclusive.

## Quirks and warnings

Since mpm-itk has to be able to `setuid()`, it runs as root (although restricted with POSIX capabilities and seccomp v2 where possible) until the request is parsed and the vhost determined. This means that any code execution hole before the request is parsed will be a potential root security hole. (The most likely place is probably in mod_ssl.) This is not likely to change in the near future, as socket passing, the most likely alternative solution, is very hard to get to work properly in a number of common use cases (e.g. SSL).

The lack of socket passing also leads to another minor quirk: If you connect to httpd, make a request and then make a request on the same connection that gets handled by a different uid, mpm-itk simply shuts down the connection. This is perfectly legal according to RFC 2616 section 8.1.4, and all major clients seem to handle it well; the web server simply simulates a timeout, and the client just opens a new connection and retries the request. However, there is a small performance hit, and thus you should avoid including content from multiple uids in the same page.

Each forked connection process is additionally pinned to the first host name it serves: if a later request on the same connection comes in with a different `Host:` header (even one that resolves to the same uid, e.g. through `ITKConfigSQL`), the connection is shut down before the request is served. A tenant's process — and everything it has opened or cached, including the inherited MySQL session — is therefore never reused for a different hostname.

Inherited from upstream mpm-itk: for a request that will be served by a tenant uid, `stat()` and `.htaccess` reads still happen before the uid switch, with the elevated (root/capability) read access still in effect. An attacker who cannot read `.htaccess` after the switch does not get the file contents, but this is defence-in-depth we recommend compensating for: use `AllowOverride None` on tenant trees and avoid `FollowSymLinks` there, so a tenant cannot place symlinks to files the tenant uid could otherwise not read through a request.

Note that mpm-itk is nowhere as tested as, say, prefork. That being said, it's being run in production at several sites in the world, both hobbyist and commercial, some as large as ~10 million hits a day.

### Issue with sending mails with PHP and Exim

When using ITK and trying to use the `mail()` command in PHP you might get the following error:

```
Warning: mail(): Sendmail exited with non-zero exit code 1 in XXXX line ZZ
```

The Exim log will say something like:

```
unable to set gid=35361 or uid=0 (euid=0): forcing real = effective
Failed to get user name for uid 35361
```

This is because ITK prevents setting the UID to root, which is what the exim sendmail command is trying to do. This is documented in [Debian issue #797653](https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=797653).

A fix is to use something else to send emails, like `nullmailer` or `ssmtp`. These can be configured in the `php.ini` directive `sendmail_path`.

## Licensing

mpm-itk is licensed under the Apache License, version 2.0, like the rest of Apache.

## Compilation

If you cannot use a distribution package, you should strive to use the 2.4.x series; it is much easier to install then the 2.2.x series. Simply run ./configure && make && sudo make install from the unpacked mpm-itk directory, which will build and install the module. (If apxs if not in your path, you'll need to give something like --with-apxs=/usr/local/apache2/bin/apxs to configure.) You can then write LoadModule mpm_itk_module modules/mpm_itk.so in your httpd.conf. Remember that mpm-itk only works with non-threaded MPMs, such as the prefork MPM.

This is a prerelease version of mpm-itk for Apache 2.4.7 or newer.
2.4.6 or before will not work; for 2.2.x, there's an entirely different
patch set (see http://mpm-itk.sesse.net/).

It is much less tested than the 2.2.x series, so exercise caution;
however, several organizations do run it in production. Follow the
mpm-itk mailing list (http://lists.err.no/mailman/listinfo/mpm-itk)
for more information as it becomes available.

To build, simply run configure and then make; you may have to adjust the apxs
path, e.g.

  ./configure --with-apxs=apxs2

or

  ./configure --with-apxs=/usr/local/apache2/bin/apxs

Similarly, make install (as root) will install the module, after which you can add

  LoadModule mpm_itk_module modules/mpm_itk.so

to your httpd.conf.
