/* Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * Portions copyright 2005-2016 Steinar H. Gunderson <sgunderson@bigfoot.com>.
 * Licensed under the same terms as the rest of Apache.
 *
 * Portions copyright 2008 Knut Auvor Grythe <knut@auvor.no>.
 * Licensed under the same terms as the rest of Apache.
 */

#define MPMITK_VERSION "2.4.7-04"

#include "config.h"

#include "apr.h"
#include "apr_portable.h"
#include "apr_strings.h"
#include "apr_thread_proc.h"
#include "apr_signal.h"

# define _DBG(text,par...) \
    ap_log_error(APLOG_MARK, APLOG_WARNING, 0, NULL, \
                "(itkmpm: pid=%d uid=%d, gid=%d) %s(): " text, \
                getpid(), getuid(), getgid(), __FUNCTION__, par)

#define APR_WANT_STDIO
#define APR_WANT_STRFUNC
#include "apr_want.h"

#if APR_HAVE_UNISTD_H
#include <unistd.h>
#endif
#if APR_HAVE_SYS_TYPES_H
#include <sys/types.h>
#endif
#include <pwd.h>
#include <grp.h>

#include "ap_config.h"
#include "httpd.h"
#include "http_main.h"
#include "http_log.h"
#include "http_config.h"
#include "http_core.h"          /* for get_remote_host */
#include "http_connection.h"
#include "http_request.h"
#include "scoreboard.h"
#include "ap_mpm.h"
#include "util_mutex.h"
#include "mpm_common.h"
#include "unixd.h"
#include "ap_listen.h"
#include "ap_mmn.h"
#include "apr_poll.h"
#include "ap_expr.h"
#include "apr_dbd.h"
#include "mod_dbd.h"

#include "seccomp.h"

#ifdef HAVE_TIME_H
#include <time.h>
#endif
#ifdef HAVE_SYS_PROCESSOR_H
#include <sys/processor.h> /* for bindprocessor() */
#endif

#include <signal.h>
#include <sys/times.h>

#if HAVE_LIBCAP
#include <sys/prctl.h>
#include <sys/capability.h>
#endif


/* config globals */

static uid_t ap_itk_min_uid=1;
static uid_t ap_itk_max_uid=UINT_MAX;
static gid_t ap_itk_min_gid=1;
static gid_t ap_itk_max_gid=UINT_MAX;

#if HAVE_LIBCAP
static int ap_itk_enable_caps=1;
#endif

module AP_MODULE_DECLARE_DATA mpm_itk_module;

#define UNSET_NICE_VALUE 100

typedef struct
{
    uid_t uid;
    gid_t gid;
    char *username;
    int nice_value;
    ap_expr_info_t *uid_expr;
    ap_expr_info_t *gid_expr;
} itk_per_dir_conf;

typedef struct
{
    int max_clients_vhost;
    /* per-vhost DB lookups (ITKConfigSQL) */
    const char *dbd_query;     /* raw SQL, prepared via mod_dbd */
    const char *dbd_label;     /* statement label (the SQL itself) */
    ap_expr_info_t **dbd_params;
    int dbd_nparams;
    /* DB-provided DocumentRoot values must live under this absolute prefix
     * (defence in depth; NULL/empty = no prefix restriction). */
    const char *docroot_prefix;
} itk_server_conf;

AP_DECLARE_DATA int ap_has_irreversibly_setuid = 0;

/* Only in use if not enabling capabilities. */
AP_DECLARE_DATA uid_t saved_unixd_uid = -1;
AP_DECLARE_DATA gid_t saved_unixd_gid = -1;

/* Optional functions from mod_dbd, resolved in itk_pre_config() (before the
 * configuration files are parsed). They stay NULL when mod_dbd is not loaded
 * or not built: ITKConfigSQL then fails the config (like mod_rewrite's dbd:
 * maps), so the admin is told to load mod_dbd. */
static APR_OPTIONAL_FN_TYPE(ap_dbd_acquire) *itk_dbd_acquire = NULL;
static APR_OPTIONAL_FN_TYPE(ap_dbd_prepare) *itk_dbd_prepare = NULL;

/* Per-request result of the ITKConfigSQL lookup, cached in r->request_config
 * by itk_translate_name() and consumed by itk_post_perdir_config() so the
 * query runs once per request. The -1/NULL/UNSET sentinels mean "column not
 * returned by the row", in which case the static directive applies. `got`
 * records the outcome of the lookup itself (1 = a row was returned, 0 = no
 * row, -1 = hard error) so later consumers can map it to a status (404 on
 * no match, 503 on failure) even when the result was cached. */
typedef struct {
    uid_t uid;
    gid_t gid;
    const char *user;
    const char *group;
    int nice_value;
    const char *docroot;
    int got;
} itk_dbd_result_t;

/* forward declarations (full definitions live with the directives below) */
static int itk_run_dbd_lookup(request_rec *r, itk_server_conf *sconf,
                              itk_dbd_result_t *out);
static itk_dbd_result_t *itk_dbd_result_get(request_rec *r,
                                            itk_server_conf *sconf,
                                            int *got);
static int itk_dbd_lookup_status(request_rec *r, itk_dbd_result_t *res);
static int itk_translate_name(request_rec *r);

static int itk_pre_drop_privileges(apr_pool_t *pool, server_rec *s)
{
#if HAVE_LIBCAP
    if (ap_itk_enable_caps) {
        /* mod_unixd will drop down to a normal user. This means that even if an
         * attacker manage to execute code before setuid(), he/she cannot write to
         * files owned by uid 0, such as /etc/crontab. We'll need to keep our extra
         * privileges, though, since we need them for the actual query processing
         * later, so specify that we'll keep them across the setuid that is soon to
         * come.
         *
         * Note that since we still have CAP_SETUID, an attacker can setuid(0)
         * and get around this. Thus, we disallow setuid(0) if the platform
         * allows it.
         */
        restrict_setuid_range(ap_itk_min_uid, ap_itk_max_uid, ap_itk_min_gid, ap_itk_max_gid);
        if (prctl(PR_SET_KEEPCAPS, 1)) {
            ap_log_error(APLOG_MARK, APLOG_EMERG, errno, NULL, "prctl(PR_SET_KEEPCAPS, 1) failed");
            exit(APEXIT_CHILDFATAL);
        }
        return OK;
    }
#endif
    restrict_setuid_range(ap_itk_min_uid, ap_itk_max_uid, ap_itk_min_gid, ap_itk_max_gid);
    /* Fiddle with mod_unixd's structures so that it doesn't drop uid 0;
     * we need that, since we don't have capabilities.
     */
    saved_unixd_uid = ap_unixd_config.user_id;
    saved_unixd_gid = ap_unixd_config.group_id;
    ap_unixd_config.user_id = 0;
    ap_unixd_config.group_id = 0;
    return OK;
}

static int itk_post_drop_privileges(apr_pool_t *pool, server_rec *s)
{
#if HAVE_LIBCAP
    if (ap_itk_enable_caps) {
        cap_t caps;
        cap_value_t suidcaps[] = {
            CAP_SETUID,
            CAP_SETGID,
            CAP_DAC_READ_SEARCH,
            CAP_SYS_NICE,
        };

        /* We don't need to keep capabilities across setuid anymore, so stop that. */
        if (prctl(PR_SET_KEEPCAPS, 0)) {
            ap_log_error(APLOG_MARK, APLOG_EMERG, errno, NULL, "prctl(PR_SET_KEEPCAPS, 0) failed");
            exit(APEXIT_CHILDFATAL);
        }

        /* Now drop as many privileges as we can. We'll still
         * access files with uid=0, and we can setuid() to anything, but
         * at least there's tons of other evilness (like loading kernel
         * modules) we can't do directly. (The setuid() capability will
         * go away automatically when we setuid() or exec() -- the former
         * is likely to come first.)
         */
        caps = cap_init();
        cap_clear(caps);
        cap_set_flag(caps, CAP_PERMITTED, sizeof(suidcaps)/sizeof(cap_value_t), suidcaps, CAP_SET);
        cap_set_flag(caps, CAP_EFFECTIVE, sizeof(suidcaps)/sizeof(cap_value_t), suidcaps, CAP_SET);
        cap_set_proc(caps);
        cap_free(caps);
        return OK;
    }
#endif
    // Restore the configured unixd uid/gid.
    ap_unixd_config.user_id = saved_unixd_uid;
    ap_unixd_config.group_id = saved_unixd_gid;
    return OK;
}

static int have_forked = 0;

/*
 * The hostname this forked per-connection process is pinned to: the first
 * host it served. fork() gives the connection child its own copy (NULL in the
 * prefork parent, so each new connection starts fresh), and any later main
 * request on the same connection that names a different Host is refused (see
 * itk_translate_name()). This makes sure a process - and with it its uid,
 * docroot and any cached/opened state such as the inherited MySQL session - is
 * never reused for a different tenant.
 */
static const char *itk_pinned_host = NULL;

/*
 * Exit the per-connection child without running atexit() handlers.
 *
 * This module forks a child per connection (see itk_fork_process()). With
 * ITKConfigSQL, the mod_dbd session is opened by the prefork server child
 * *before* it forks, so the per-connection child inherits the MySQL socket.
 * libmysqlclient registers an atexit() handler (during my_init()) that sends
 * COM_QUIT on every connection when the process exits. If the per-connection
 * child ran exit(0), that COM_QUIT would go out on the socket shared with the
 * server child that still pools the session, silently killing it.
 *
 * _exit() skips atexit() handlers (and stdio flushing) but does not close
 * file descriptors, so the inherited MySQL socket simply stays open for the
 * server child to keep using - the only thing that must not happen is the
 * child talking on it.
 */
static void itk_child_exit(int status)
{
    _exit(status);
}

int itk_fork_process(conn_rec *c)
{
    if (have_forked) {
         return DECLINED;
    }

    pid_t pid = fork(), child_pid;
    int status;
    switch (pid) {
    case -1:
      ap_log_error(APLOG_MARK, APLOG_ERR, errno, NULL, "fork: Unable to fork new process");
      return HTTP_INTERNAL_SERVER_ERROR;
    case 0:
        /* Child; runs processing as usual, then dies.
         * This is a bit tricky in that we need to run ap_run_process_connection()
         * even though we are a process_connection hook ourselves! That is the only
         * way we can exit cleanly after the hook is done. Thus, we set have_forked
         * to signal that we don't want to end up in infinite recursion.
         */
        have_forked = 1;
        ap_close_listeners();
        ap_run_process_connection(c);
        ap_lingering_close(c);
        itk_child_exit(0);
    default: /* parent; just wait for child to be done */
      do {
          child_pid = waitpid(pid, &status, 0);
      } while (child_pid == -1 && errno == EINTR);

      if (child_pid != pid || !WIFEXITED(status)) {
          if (WIFSIGNALED(status)) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "child died with signal %u", WTERMSIG(status));
          } else if (WEXITSTATUS(status) != 0) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "child exited with non-zero exit status %u", WEXITSTATUS(status));
          } else {
        ap_log_error(APLOG_MARK, APLOG_ERR, errno, NULL, "waitpid() failed");
          }
          exit(1);
      }

        /*
         * It is important that ap_lingering_close() is called in the child
         * and not here, since some modules (like mod_ssl) needs to know the state
         * from earlier in the connection to be able to finish correctly.
         * However, we close the socket itself here so that we don't keep a
         * reference to it around, and then set the socket pointer to NULL so
         * that when prefork tries to close it, it goes into early exit.
         */
        apr_socket_close(ap_get_conn_socket(c));
        ap_set_core_module_config(c->conn_config, NULL);

        /* make sure the MPM does not process this connection */
        return OK;
    }
}

static int itk_init_handler(apr_pool_t *p, apr_pool_t *plog,
                            apr_pool_t *ptemp, server_rec *s)
{
    int threaded;
    int ret = ap_mpm_query(AP_MPMQ_IS_THREADED, &threaded) != APR_SUCCESS;
    if (ret != APR_SUCCESS || threaded) {
        ap_log_perror(APLOG_MARK, APLOG_CRIT, ret, ptemp,
                      "mpm-itk cannot use threaded MPMs; please use prefork.");
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    ap_add_version_component(p, "mpm-itk/" MPMITK_VERSION);
    return OK;
}

static int itk_post_perdir_config(request_rec *r)
{
    uid_t wanted_uid;
    gid_t wanted_gid;
    const char *wanted_username;
    int err = 0;

    itk_server_conf *sconf =
        (itk_server_conf *) ap_get_module_config(r->server->module_config, &mpm_itk_module);
    itk_per_dir_conf *dconf;
    itk_dbd_result_t *dbd = NULL;

    /* The ITKConfigSQL lookup already ran in itk_translate_name() (and is
     * cached per request), where it also applied the DocumentRoot. Reuse it
     * here so the query runs once; fields left at their sentinel values
     * (-1/NULL/UNSET) fall back to the static directives. If the lookup only
     * needs to run now (e.g. for a subrequest), do it without a docroot. The
     * no-match (404) / failure (503) statuses are enforced here as well,
     * since this hook runs for every request. */
    if (sconf->dbd_query != NULL) {
        int got = 0;
        int status;
        dbd = itk_dbd_result_get(r, sconf, &got);
        status = itk_dbd_lookup_status(r, dbd);
        if (status != OK) {
            return status;
        }
    }

    dconf = (itk_per_dir_conf *) ap_get_module_config(r->per_dir_config, &mpm_itk_module);

    /* Resolve MaxClientsVHost: DB cannot set this */
    {
        int max_clients_vhost = sconf->max_clients_vhost;

        if (max_clients_vhost > 0) {
            worker_score *ws;
            char my_vhost[sizeof(ws->vhost)];
            apr_snprintf(my_vhost, sizeof(my_vhost), "%s:%d",
                         r->server->server_hostname,
                         r->connection->local_addr->port);

            int daemons_limit;
            ap_mpm_query(AP_MPMQ_HARD_LIMIT_DAEMONS, &daemons_limit);

            int i, num_other_servers = 0;
            for (i = 0; i < daemons_limit; ++i) {
                worker_score *ws = ap_get_scoreboard_worker_from_indexes(i, 0);
                if (ws->status >= SERVER_BUSY_READ && strcmp(ws->vhost, my_vhost) == 0)
                    ++num_other_servers;
            }

            if (num_other_servers > max_clients_vhost) {
                ap_log_error(APLOG_MARK, APLOG_WARNING, 0, NULL,
                             "MaxClientsVHost reached for %s, refusing client.",
                             my_vhost);
                return HTTP_SERVICE_UNAVAILABLE;
            }
        }
    }

    /* Resolve NiceValue: DB row value overrides the static per-dir directive. */
    {
        int nice_value = dconf->nice_value;

        if (dbd != NULL && dbd->nice_value != UNSET_NICE_VALUE) {
            nice_value = dbd->nice_value;
        }

        if (nice_value != UNSET_NICE_VALUE &&
            setpriority(PRIO_PROCESS, 0, nice_value)) {
            _DBG("setpriority(): %s", strerror(errno));
            err = 1;
        }
    }

    wanted_uid = dconf->uid;
    wanted_gid = dconf->gid;
    wanted_username = dconf->username;

    if (wanted_uid == -1 || wanted_gid == -1) {
        wanted_uid = ap_unixd_config.user_id;
        wanted_gid = ap_unixd_config.group_id;
        wanted_username = ap_unixd_config.user_name;
    }

    /* AssignUserIDExpr and AssignGroupIDExpr override AssignUserID and defaults. */
    if (dconf->uid_expr != NULL) {
      struct passwd *ent;
      const char *err;
      wanted_username = ap_expr_str_exec(r, dconf->uid_expr, &err);
      if (err) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, NULL,
            "Error while parsing AssignUserIDExpr expression: %s",
            err);
        return HTTP_INTERNAL_SERVER_ERROR;
      }

      if (!(ent = getpwnam(wanted_username))) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, NULL,
            "AssignUserIDExpr returned '%s', which is not a valid user name",
            wanted_username);
        return HTTP_INTERNAL_SERVER_ERROR;
      }

      wanted_uid = ent->pw_uid;
    }
    if (dconf->gid_expr != NULL) {
      struct group *ent;
      const char *err;
      const char *wanted_groupname = ap_expr_str_exec(r, dconf->gid_expr, &err);
      if (err) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, NULL,
            "Error while parsing AssignGroupIDExpr expression: %s",
            err);
        return HTTP_INTERNAL_SERVER_ERROR;
      }

      if (!(ent = getgrnam(wanted_groupname))) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, NULL,
            "AssignGroupIDExpr returned '%s', which is not a valid group name",
            wanted_groupname);
        return HTTP_INTERNAL_SERVER_ERROR;
      }

      wanted_gid = ent->gr_gid;
    }

    /* A matching DB row overrides the static directives above.
     * Numeric ids skip getpwnam/getgrnam; names are resolved to a number. */
    if (dbd != NULL) {
        if (dbd->user != NULL) {
            struct passwd *ent = getpwnam(dbd->user);
            if (!ent) {
                ap_log_error(APLOG_MARK, APLOG_ERR, 0, NULL,
                    "ITKConfigSQL returned user '%s', which is not a valid user name",
                    dbd->user);
                return HTTP_INTERNAL_SERVER_ERROR;
            }
            wanted_uid = ent->pw_uid;
            wanted_username = dbd->user;
        }
        if (dbd->group != NULL) {
            struct group *ent = getgrnam(dbd->group);
            if (!ent) {
                ap_log_error(APLOG_MARK, APLOG_ERR, 0, NULL,
                    "ITKConfigSQL returned group '%s', which is not a valid group name",
                    dbd->group);
                return HTTP_INTERNAL_SERVER_ERROR;
            }
            wanted_gid = ent->gr_gid;
        }
        if (dbd->uid != (uid_t)-1) {
            wanted_uid = dbd->uid;
        }
        if (dbd->gid != (gid_t)-1) {
            wanted_gid = dbd->gid;
        }
    }

    if (wanted_uid < 1 || wanted_gid < 1) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, NULL,
            "ITK: cannot set uid=%d, gid=%d (<1)",
            wanted_uid, wanted_gid);
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    /* Debug: log what we are about to run as, and where it came from. */
    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                  "itk: running as uid=%d gid=%d username='%s' "
                  "(itk: ITKConfigSQL uid=%d gid=%d user='%s' group='%s')",
                  (int) wanted_uid, (int) wanted_gid,
                  wanted_username ? wanted_username : "(null)",
                  (int) (dbd ? dbd->uid : (uid_t)-1),
                  (int) (dbd ? dbd->gid : (gid_t)-1),
                  dbd && dbd->user ? dbd->user : "(null)",
                  dbd && dbd->group ? dbd->group : "(null)");

    /* setuid() at least on the first request, but from there only if we need to change anything.
     * (Those requests will almost certainly fail.)
     */
    if ((!err && !ap_has_irreversibly_setuid) || wanted_uid != getuid() || wanted_gid != getgid()) {
        if (setgid(wanted_gid)) {
            _DBG("setgid(%d): %s", wanted_gid, strerror(errno));
            if (wanted_gid < ap_itk_min_gid || wanted_gid > ap_itk_max_gid) {
                ap_log_error(APLOG_MARK, APLOG_NOTICE, 0, NULL,
                             "This is most likely due to the current LimitGIDRange setting.");
            }
            err = 1;
        } else if (initgroups(wanted_username, wanted_gid)) {
            _DBG("initgroups(%s, %d): %s", wanted_username, wanted_gid, strerror(errno));
            err = 1;
        } else if (setuid(wanted_uid)) {
            _DBG("setuid(%d): %s", wanted_uid, strerror(errno));
            if (wanted_uid < ap_itk_min_uid || wanted_uid > ap_itk_max_uid) {
                ap_log_error(APLOG_MARK, APLOG_NOTICE, 0, NULL,
                             "This is most likely due to the current LimitUIDRange setting.");
            }
            err = 1;
        } else {
#if HAVE_LIBCAP
            if (ap_itk_enable_caps) {
                /* Drop our remaining privileges. Normally setuid() would do this
                 * for us, but since we were previously not uid 0 (just a normal
                 * user with CAP_SETUID), we need to do it ourselves.
                 */
                cap_t caps;
                caps = cap_init();
                cap_clear(caps);
                cap_set_proc(caps);
                cap_free(caps);
            }
#endif
            ap_has_irreversibly_setuid = 1;
        }
    }

    if (err) {
        if (ap_has_irreversibly_setuid) {
            /* Most likely a case of switching uid/gid within a persistent
             * connection; the RFCs allow us to just close the connection
             * at anytime, so we excercise our right. :-)
             */
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, NULL,
            "Couldn't set uid/gid/priority, closing connection.");
        ap_lingering_close(r->connection);
        itk_child_exit(0);
        } else {
            /* Something went wrong even this is the first request.
             * We need to notify the user.
             */
            return HTTP_INTERNAL_SERVER_ERROR;
        }
    }

    return OK;
}



/*
 * If we are in a persistent connection, we might end up in a state
 * where we can no longer read .htaccess files because we have already
 * setuid(). This can either be because the previous request was for
 * another vhost (basically the same problem as when setuid() fails in
 * itk.c), or it can be because a .htaccess file is readable only by
 * root.
 *
 * In any case, we don't want to give out a 403, since the request has
 * a very real chance of succeeding on a fresh connection (where
 * presumably uid=0). Thus, we give up serving the request on this
 * TCP connection, and do a hard close of the socket. As long as we're
 * in a persistent connection (and there _should_ not be a way this
 * would happen on the first request in a connection, save for subrequests,
 * which we special-case), this is allowed, as it is what happens on
 * a timeout. The browser will simply open a new connection and try
 * again (there's of course a performance hit, though, both due to
 * the new connection setup and the fork() of a new server child).
 */
static apr_status_t itk_dirwalk_stat(apr_finfo_t *finfo, request_rec *r,
                                     apr_int32_t wanted)
{
    apr_status_t status = apr_stat(finfo, r->filename, wanted, r->pool);
    if (ap_has_irreversibly_setuid && r->main == NULL && APR_STATUS_IS_EACCES(status)) {
        ap_log_rerror(APLOG_MARK, APLOG_WARNING, status, r,
                      "Couldn't read %s, closing connection.",
                      r->filename);
        ap_lingering_close(r->connection);
        itk_child_exit(0);
    }
    return status;
}

/* See itk_dirwalk_stat() for rationale. */
static apr_status_t itk_open_htaccess(request_rec *r,
                                      const char *dir_name, const char *access_name,
                                      ap_configfile_t **conffile, const char **full_name)
{
    int status;

    if (!ap_has_irreversibly_setuid || r->main != NULL) {
        return AP_DECLINED;
    }

    *full_name = ap_make_full_path(r->pool, dir_name, access_name);
    status = ap_pcfg_openfile(conffile, r->pool, *full_name);

    if (APR_STATUS_IS_EACCES(status)) {
        ap_log_rerror(APLOG_MARK, APLOG_WARNING, errno, r,
                      "Couldn't read %s, closing connection.",
                      *full_name);
        ap_lingering_close(r->connection);
        itk_child_exit(0);
    }

    return status;
}

/* Resolve the mod_dbd optional functions. Runs in pre_config, i.e. after all
 * modules have registered (see comment in itk_hooks). If mod_dbd is absent
 * they stay NULL and ITKConfigSQL fails the config at parse time. */
static int itk_pre_config(apr_pool_t *p, apr_pool_t *plog, apr_pool_t *ptemp)
{
    itk_dbd_acquire = APR_RETRIEVE_OPTIONAL_FN(ap_dbd_acquire);
    itk_dbd_prepare = APR_RETRIEVE_OPTIONAL_FN(ap_dbd_prepare);
    return OK;
}

static void itk_hooks(apr_pool_t *p)
{
    /* add our version component on init, and check that we are under prefork */
    ap_hook_pre_config(itk_pre_config, NULL, NULL, APR_HOOK_MIDDLE);
    /* translate as early as possible so the DB-provided docroot (and its
     * 404/503 status) takes effect for tenant hosts; proxied requests and
     * non '/' URIs are let through via the guard inside the hook. */
    ap_hook_translate_name(itk_translate_name, NULL, NULL, APR_HOOK_REALLY_FIRST);
    ap_hook_post_config(itk_init_handler, NULL, NULL, APR_HOOK_MIDDLE);

    /* we need to hook into the privilege dropping both before and after mod_unixd */
    ap_hook_drop_privileges(itk_pre_drop_privileges, NULL, NULL, APR_HOOK_FIRST);
    ap_hook_drop_privileges(itk_post_drop_privileges, NULL, NULL, APR_HOOK_LAST);

    /* fork just before ap_run_create_connection() is called */
    ap_hook_process_connection(itk_fork_process, NULL, NULL, APR_HOOK_REALLY_FIRST);

    /* set the uid as fast as possible, but not before merging per-dir config */
    ap_hook_post_perdir_config(itk_post_perdir_config, NULL, NULL, APR_HOOK_REALLY_FIRST);

    /* replace core_dirwalk_stat so that we can kill the connection on stat() failure */
    ap_hook_dirwalk_stat(itk_dirwalk_stat, NULL, NULL, APR_HOOK_MIDDLE);

    /* hook htaccess check so we can kill the connection on .htaccess open() failure */
    ap_hook_open_htaccess(itk_open_htaccess, NULL, NULL, APR_HOOK_REALLY_FIRST); 
}

static const char *assign_user_id (cmd_parms *cmd, void *ptr, const char *user_name, const char *group_name)
{
    itk_per_dir_conf *dconf = (itk_per_dir_conf *) ptr;

    const char *err = ap_check_cmd_context(cmd, NOT_IN_HTACCESS);
    if (err) {
        return err;
    }

    dconf->username = apr_pstrdup(cmd->pool, user_name);
    dconf->uid = ap_uname2id(user_name);
    dconf->gid = ap_gname2id(group_name);
    return NULL;
}

static const char *limit_uid_range(cmd_parms *cmd, void *dummy, const char *min_arg, const char *max_arg)
{
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }

    ap_itk_min_uid = atoi(min_arg);
    ap_itk_max_uid = atoi(max_arg);
    if (ap_itk_min_uid < 1 || ap_itk_max_uid < ap_itk_min_uid) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, NULL,
                     "LimitUIDRange %d %d is invalid; uid 0 is never "
                     "allowed, so the minimum has been set to 1 (and any "
                     "maximum below it made 1).",
                     ap_itk_min_uid, ap_itk_max_uid);
        ap_itk_min_uid = 1;
        if (ap_itk_max_uid < 1) {
            ap_itk_max_uid = 1;
        }
    }
    return NULL;
}

static const char *limit_gid_range(cmd_parms *cmd, void *dummy, const char *min_arg, const char *max_arg)
{
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }

    ap_itk_min_gid = atoi(min_arg);
    ap_itk_max_gid = atoi(max_arg);
    if (ap_itk_min_gid < 1 || ap_itk_max_gid < ap_itk_min_gid) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, NULL,
                     "LimitGIDRange %d %d is invalid; gid 0 is never "
                     "allowed, so the minimum has been set to 1 (and any "
                     "maximum below it made 1).",
                     ap_itk_min_gid, ap_itk_max_gid);
        ap_itk_min_gid = 1;
        if (ap_itk_max_gid < 1) {
            ap_itk_max_gid = 1;
        }
    }
    return NULL;
}


#if HAVE_LIBCAP
static const char *enable_caps(cmd_parms *cmd, void *dummy, int arg)
{
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }
    ap_itk_enable_caps = arg;
    return NULL;
}
#endif


static const char *assign_user_id_expr (cmd_parms *cmd, void *ptr, const char *user_name_expr)
{
    itk_per_dir_conf *dconf = (itk_per_dir_conf *) ptr;

    const char *err;

    err = ap_check_cmd_context(cmd, NOT_IN_HTACCESS);
    if (err) {
        return err;
    }

    dconf->uid_expr = ap_expr_parse_cmd_mi(cmd,
                                           user_name_expr,
                                           AP_EXPR_FLAG_STRING_RESULT,
                                           &err,
                                           NULL,
                                           AP_CORE_MODULE_INDEX);
    if (err) {
        return err;
    }

    return NULL;
}

static const char *assign_group_id_expr (cmd_parms *cmd, void *ptr, const char *group_name_expr)
{
    itk_per_dir_conf *dconf = (itk_per_dir_conf *) ptr;

    const char *err;

    err = ap_check_cmd_context(cmd, NOT_IN_HTACCESS);
    if (err) {
        return err;
    }

    dconf->gid_expr = ap_expr_parse_cmd_mi(cmd,
                                           group_name_expr,
                                           AP_EXPR_FLAG_STRING_RESULT,
                                           &err,
                                           NULL,
                                           AP_CORE_MODULE_INDEX);
    if (err) {
        return err;
    }
    return NULL;
}

static const char *set_max_clients_vhost (cmd_parms *cmd, void *dummy, const char *arg)
{
    itk_server_conf *sconf =
        (itk_server_conf *) ap_get_module_config(cmd->server->module_config, &mpm_itk_module);
    sconf->max_clients_vhost = atoi(arg);
    return NULL;
}

static const char *set_nice_value (cmd_parms *cmd, void *ptr, const char *arg)
{
    itk_per_dir_conf *dconf = (itk_per_dir_conf *) ptr;
    int nice_value = atoi(arg);

    if (nice_value < -20) {
        ap_log_error(APLOG_MARK, APLOG_STARTUP, 0, NULL,
                     "WARNING: NiceValue of %d is below -20, increasing NiceValue to -20.",
                     nice_value);
        nice_value = -20;
    }
    else if (nice_value > 19) {
        ap_log_error(APLOG_MARK, APLOG_STARTUP, 0, NULL,
                     "WARNING: NiceValue of %d is above 19, lowering NiceValue to 19.",
                     nice_value);
        nice_value = 19;
    }
    dconf->nice_value = nice_value;
    return NULL;
}


/* == ITKConfigSQL / ITKConfigParam: retrieve per-vhost directives from a RDBMS ==
 *
 * Example:
 *   ITKConfigSQL "SELECT id + 20000 AS uid
 *                 FROM clients WHERE domain = %s;"
 *   ITKConfigParam 1 "%{SERVER_NAME}"
 *
 * Supported result columns (matched case-insensitively):
 *   uid             -> numeric uid           (NOT name-based; avoids getpwnam)
 *   gid             -> numeric gid
 *   user            -> user name, resolved via getpwnam()
 *   group           -> group name, resolved via getgrnam()
 *   NiceValue       -> per-vhost nice priority (-20..19)
 *   DocumentRoot    -> absolute path used as the per-vhost document root
 *
 * The DocumentRoot (and only it) is applied very early, in a translate_name
 * hook, so that file serving and <Directory> access control use it, exactly
 * like mod_vhost_alias does. The other columns are resolved in
 * itk_post_perdir_config.
 *
 * A single row must not set both user and uid (nor group and gid): that
 * would be ambiguous, so it is refused.
 *
 * Resolution order: a column returned by the DB row overrides the regular
 * directives (AssignUserID/Expr, AssignGroupIDExpr,
 * NiceValue, DocumentRoot) which act as defaults. If no ITKConfigSQL is
 * configured, or a value is not returned by the query, those directives
 * apply as before.
 *
 * ITKConfigSQL requires mod_dbd to be loaded, otherwise it is a config
 * error (like mod_rewrite's dbd: maps).
 */

static const char *itk_config_sql(cmd_parms *cmd, void *dummy, const char *query)
{
    itk_server_conf *c = ap_get_module_config(cmd->server->module_config,
                                              &mpm_itk_module);

    if (query == NULL || *query == '\0') {
        return "ITKConfigSQL: no SQL statement given";
    }

    /* mod_dbd must be loaded for ITKConfigSQL to work. Fail the config
     * (like mod_rewrite does for dbd: maps) if it is missing. */
    if (itk_dbd_prepare == NULL || itk_dbd_acquire == NULL) {
        return "ITKConfigSQL requires mod_dbd to be loaded";
    }

    /* mod_rewrite's dbd: map uses the query itself as the statement label.
     * Prepared at config time: ap_dbd_prepare may only run at startup. */
    c->dbd_query = apr_pstrdup(cmd->pool, query);
    c->dbd_label = apr_pstrdup(cmd->pool, query);
    itk_dbd_prepare(cmd->server, query, c->dbd_label);

    return NULL;
}

/* ITKConfigParam N "expr": bind an Apache expression to the Nth %s of ITKConfigSQL. */
static const char *itk_config_param(cmd_parms *cmd, void *dummy, const char *index,
                                    const char *expr)
{
    itk_server_conf *c = ap_get_module_config(cmd->server->module_config,
                                              &mpm_itk_module);
    ap_expr_info_t *parsed;
    const char *err = NULL;
    long n;

    if (expr == NULL || *expr == '\0') {
        return "ITKConfigParam: no expression given";
    }
    if (index == NULL || index[0] < '0' || index[0] > '9') {
        return "ITKConfigParam: parameter index must be a positive integer";
    }

    n = strtol(index, NULL, 10);
    if (n < 1 || n > 32) {
        return "ITKConfigParam: parameter index must be between 1 and 32";
    }

    parsed = ap_expr_parse_cmd_mi(cmd, expr, AP_EXPR_FLAG_STRING_RESULT, &err, NULL,
                                  AP_CORE_MODULE_INDEX);
    if (err) {
        return apr_pstrcat(cmd->pool, "ITKConfigParam: ", err, NULL);
    }

    if (c->dbd_nparams == 0) {
        c->dbd_params = apr_pcalloc(cmd->pool, sizeof(ap_expr_info_t *) * 33);
    }
    if (n > c->dbd_nparams) {
        c->dbd_nparams = (int) n;
    }
    c->dbd_params[n - 1] = parsed;

    return NULL;
}

/* ITKConfigDocrootPrefix "path": restrict the DB-provided DocumentRoot to an
 * absolute directory prefix (defence in depth). A root that is not absolute,
 * not normalized, or outside the prefix is refused at request time. */
static const char *itk_config_docroot_prefix(cmd_parms *cmd, void *dummy,
                                             const char *arg)
{
    itk_server_conf *c = ap_get_module_config(cmd->server->module_config,
                                              &mpm_itk_module);

    if (arg == NULL || *arg == '\0') {
        return "ITKConfigDocrootPrefix: no prefix given";
    }
    if (arg[0] != '/') {
        return "ITKConfigDocrootPrefix: prefix must be an absolute path";
    }

    c->docroot_prefix = apr_pstrdup(cmd->pool, arg);
    return NULL;
}

/* Run the ITKConfigSQL query once per request and fill *out with the columns
 * returned by the first row (sentinels left for columns the row does not
 * return). *out must already be initialized (see itk_dbd_result_init).
 * Returns  1 if a row was produced,
 *          0 if the query ran but no row matched, so static directives apply,
 *         -1 on a hard error (no DB handle / missing statement / failed
 *            query / ambiguous user+uid or group+gid row).
 */
static int itk_run_dbd_lookup(request_rec *r, itk_server_conf *sconf,
                              itk_dbd_result_t *out)
{
    apr_status_t rv;
    ap_dbd_t *db;
    apr_dbd_prepared_t *stmt;
    apr_dbd_results_t *res = NULL;
    apr_dbd_row_t *row = NULL;
    const apr_dbd_driver_t *driver;
    const char **params;
    const char *errmsg;
    int i, ncols;

    /* No ITKConfigSQL configured, or it was disabled because mod_dbd is
     * missing: keep the static directives. */
    if (sconf->dbd_query == NULL || itk_dbd_acquire == NULL) {
        return 0;
    }

    db = itk_dbd_acquire(r);
    if (db == NULL) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "itk: ITKConfigSQL: no DB handle available");
        return -1;
    }
    driver = db->driver;

    stmt = apr_hash_get(db->prepared, sconf->dbd_label, APR_HASH_KEY_STRING);
    if (stmt == NULL) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "itk: ITKConfigSQL: prepared statement not found");
        return -1;
    }

    /* Evaluate the ITKConfigParam expressions to strings, in order. */
    if (sconf->dbd_nparams > 0) {
        params = apr_pcalloc(r->pool, sizeof(char *) * (sconf->dbd_nparams + 1));
        for (i = 0; i < sconf->dbd_nparams; ++i) {
            const char *err = NULL;
            /* Missing params bind empty strings; set ones must not fail. */
            if (sconf->dbd_params[i] != NULL) {
                params[i] = ap_expr_str_exec(r, sconf->dbd_params[i], &err);
            }
            if (err) {
                ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                              "itk: ITKConfigSQL: error evaluating parameter %d: %s",
                              i + 1, err);
                return -1;
            }
            if (params[i] == NULL) {
                params[i] = "";
            }
        }

        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                      "itk: ITKConfigSQL: running '%s' with %d parameter(s)",
                      sconf->dbd_label, sconf->dbd_nparams);
        for (i = 0; i < sconf->dbd_nparams; ++i) {
            ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                          "itk: ITKConfigSQL: parameter %d = '%s'", i + 1, params[i]);
        }

        rv = apr_dbd_pselect(driver, r->pool, db->handle, &res, stmt,
                             0, sconf->dbd_nparams, params);
    }
    else {
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                      "itk: ITKConfigSQL: running '%s' with no parameters",
                      sconf->dbd_label);
        rv = apr_dbd_pselect(driver, r->pool, db->handle, &res, stmt,
                             0, 0, NULL);
    }

    if (rv != 0) {
        errmsg = apr_dbd_error(driver, db->handle, rv);
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "itk: ITKConfigSQL: query failed: %s", errmsg);
        return -1;
    }

    /* Only the first row is used. */
    rv = apr_dbd_get_row(driver, r->pool, res, &row, -1);
    if (rv != 0) {
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                      "itk: ITKConfigSQL: query '%s' returned no row, "
                      "keeping static directives",
                      sconf->dbd_label);
        return 0; /* no row: leave config directives in place */
    }

    ncols = apr_dbd_num_cols(driver, res);

    for (i = 0; i < ncols; ++i) {
        const char *name, *value;
        name = apr_dbd_get_name(driver, res, i);
        value = apr_dbd_get_entry(driver, row, i);
        if (name == NULL || value == NULL) {
            continue;
        }

        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                      "itk: ITKConfigSQL: returned column '%s' = '%s'",
                      name, value);

        if (ap_cstr_casecmp(name, "uid") == 0) {
            out->uid = (uid_t) strtol(value, NULL, 10);
        }
        else if (ap_cstr_casecmp(name, "gid") == 0) {
            out->gid = (gid_t) strtol(value, NULL, 10);
        }
        else if (ap_cstr_casecmp(name, "user") == 0) {
            out->user = apr_pstrdup(r->pool, value);
        }
        else if (ap_cstr_casecmp(name, "group") == 0) {
            out->group = apr_pstrdup(r->pool, value);
        }
        else if (ap_cstr_casecmp(name, "NiceValue") == 0) {
            int v = atoi(value);
            /* Don't allow to have a nice value that is below zero */
            if (v < 0) {
                v = 0;
            }
            else if (v > 19) {
                v = 19;
            }
            out->nice_value = v;
        }
        else if (ap_cstr_casecmp(name, "DocumentRoot") == 0) {
            if (value[0] != '\0') {
                out->docroot = apr_pstrdup(r->pool, value);
            }
        }
    }

    /* user+uid or group+gid in the same row is ambiguous: refuse it. */
    if (out->user != NULL && out->uid != (uid_t)-1) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "itk: ITKConfigSQL: row sets both user and uid, refusing");
        return -1;
    }
    if (out->group != NULL && out->gid != (gid_t)-1) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "itk: ITKConfigSQL: row sets both group and gid, refusing");
        return -1;
    }

    return 1;
}

/* Fill a struct with the "column absent" sentinels. */
static void itk_dbd_result_init(itk_dbd_result_t *res)
{
    res->uid = (uid_t)-1;
    res->gid = (gid_t)-1;
    res->user = NULL;
    res->group = NULL;
    res->nice_value = UNSET_NICE_VALUE;
    res->docroot = NULL;
    res->got = 0;
}

/* Fetch this request's lookup result, running the query (and caching it in
 * r->request_config) if it has not run yet. Returns a valid struct with
 * *got (and res->got) set to 1 when a row was returned, 0 when the query
 * ran but matched no row (static directives apply), and -1 on a hard
 * lookup error. */
static itk_dbd_result_t *itk_dbd_result_get(request_rec *r,
                                            itk_server_conf *sconf,
                                            int *got)
{
    itk_dbd_result_t *res =
        ap_get_module_config(r->request_config, &mpm_itk_module);

    if (res != NULL) {
        *got = res->got; /* already cached (by itk_translate_name or a previous call) */
        return res;
    }

    res = apr_pcalloc(r->pool, sizeof(itk_dbd_result_t));
    itk_dbd_result_init(res);

    if (sconf->dbd_query != NULL) {
        res->got = itk_run_dbd_lookup(r, sconf, res);
    }
    else {
        res->got = 0;
    }

    ap_set_module_config(r->request_config, &mpm_itk_module, res);
    *got = res->got;
    return res;
}

/* Map the outcome of this request's ITKConfigSQL lookup to an HTTP status:
 * a failed lookup (DB down, bad statement, ...) is reported as 503, and a
 * query that matches no row as 404.
 *
 *  -1 (error)   -> HTTP_SERVICE_UNAVAILABLE (503).
 *   0 (no row)  -> HTTP_NOT_FOUND (404).
 *   1 (row)     -> OK.
 * Returns the HTTP status to return from the hook, or OK to continue.
 * res may be NULL (a failed or not-yet-cached lookup). */
static int itk_dbd_lookup_status(request_rec *r, itk_dbd_result_t *res)
{
    int got = res ? res->got : 0;

    if (got < 0) {
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                      "itk: ITKConfigSQL lookup failed, returning %d",
                      HTTP_SERVICE_UNAVAILABLE);
        return HTTP_SERVICE_UNAVAILABLE;
    }
    if (got == 0) {
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                      "itk: ITKConfigSQL matched no row, returning %d",
                      HTTP_NOT_FOUND);
        return HTTP_NOT_FOUND;
    }

    return OK;
}

/* Validate a DB-provided DocumentRoot before any filename is built from it.
 * Returns OK when the root is usable, otherwise an HTTP error to return from
 * the hook. Defence in depth requirements (see README):
 *  - absolute, with no empty/'."'/".." components, no backslashes, and not
 *    the whole filesystem root ("/");
 *  - when ITKConfigDocrootPrefix is configured, inside that prefix.
 * A NUL inside the value is impossible here (it would end the C string), but
 * the empty case is rejected explicitly. */
static int itk_dbd_docroot_check(request_rec *r, const char *docroot,
                                 const char *prefix)
{
    const char *p;

    if (docroot == NULL || *docroot == '\0') {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "itk: ITKConfigSQL: DocumentRoot is empty");
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    if (docroot[0] != '/') {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "itk: ITKConfigSQL: DocumentRoot '%s' is not an "
                      "absolute path", docroot);
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    /* "/" would map every request to the whole filesystem. */
    if (docroot[1] == '\0') {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "itk: ITKConfigSQL: DocumentRoot '/' would expose the "
                      "whole filesystem, refusing");
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    /* Check every '/' separated component: no empty components ("//"), no
     * "." or "..", no backslashes. A trailing '/' is harmless (the caller
     * trims it when joining with the URI). */
    p = docroot + 1;
    while (*p != '\0') {
        const char *seg_end = p;
        while (*seg_end != '\0' && *seg_end != '/') {
            if (*seg_end == '\\') {
                ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                              "itk: ITKConfigSQL: DocumentRoot '%s' contains "
                              "a backslash", docroot);
                return HTTP_INTERNAL_SERVER_ERROR;
            }
            ++seg_end;
        }
        if (seg_end == p) { /* empty component, e.g. "//" */
            ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                          "itk: ITKConfigSQL: DocumentRoot '%s' is not "
                          "normalized", docroot);
            return HTTP_INTERNAL_SERVER_ERROR;
        }
        if (seg_end - p == 1 && p[0] == '.') { /* "." */
            ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                          "itk: ITKConfigSQL: DocumentRoot '%s' must not "
                          "contain '.' components", docroot);
            return HTTP_INTERNAL_SERVER_ERROR;
        }
        if (seg_end - p == 2 && p[0] == '.' && p[1] == '.') { /* ".." */
            ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                          "itk: ITKConfigSQL: DocumentRoot '%s' must not "
                          "contain '..' components", docroot);
            return HTTP_INTERNAL_SERVER_ERROR;
        }
        p = (*seg_end == '/') ? seg_end + 1 : seg_end;
    }

    /* When a prefix is configured, the root must equal it or be below it. */
    if (prefix != NULL && *prefix != '\0') {
        apr_size_t plen = strlen(prefix);
        if (strncmp(docroot, prefix, plen) != 0
            || (docroot[plen] != '\0' && docroot[plen] != '/')) {
            ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                          "itk: ITKConfigSQL: DocumentRoot '%s' is outside "
                          "the ITKConfigDocrootPrefix '%s'", docroot, prefix);
            return HTTP_INTERNAL_SERVER_ERROR;
        }
    }

    return OK;
}

/* Apply the DocumentRoot returned by ITKConfigSQL. Runs at REALLY_FIRST in
 * translate_name so the DB-provided root (and its 404/503 status) takes
 * effect for tenant hosts before any other translator; proxied requests and
 * non '/' URIs are left to mod_proxy and the other translators via the guard
 * below. Returns OK when it applied a docroot (which stops the rest of the
 * translate chain), DECLINED when there is nothing to do and 404/503 on a
 * no-match/failed lookup. */
static int itk_translate_name(request_rec *r)
{
    itk_server_conf *sconf =
        (itk_server_conf *) ap_get_module_config(r->server->module_config,
                                                 &mpm_itk_module);
    itk_dbd_result_t *res;
    int got = 0;
    int status;
    const char *docroot;
    const char *p;
    const char *host;

    /* Pin the forked process to the first host name it serves. A new TCP
     * connection gets a fresh process (the static was reset to NULL by the
     * fork in itk_fork_process()), and every request - keep-alive or not -
     * that names another host is refused, so a tenant's process can never be
     * reused for a different hostname. Subrequests and internal redirects
     * (ErrorDocument, ...) are part of serving the pinned host and inherit its
     * identity, so only main requests are checked. Same for the empty-host
     * case (HTTP/1.0 without "Host:"): we pin to the resolved server, which
     * is what the process already runs as. */
    if (r->main == NULL && r->prev == NULL) {
        host = r->hostname;
        if (host == NULL || host[0] == '\0') {
            host = r->server->server_hostname;
        }

        if (itk_pinned_host == NULL) {
            itk_pinned_host = apr_pstrdup(r->pool, host);
        }
        else if (ap_cstr_casecmp(itk_pinned_host, host) != 0) {
            ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                          "itk: connection is pinned to host '%s' but request "
                          "for host '%s' arrived on the same connection; "
                          "refusing.",
                          itk_pinned_host, host);
            ap_lingering_close(r->connection);
            itk_child_exit(0);
        }
    }

    if (sconf->dbd_query == NULL) {
        return DECLINED;
    }

    /* Do not interfere with proxied requests or non-path URIs; let mod_proxy
     * and the other translators handle them (mod_vhost_alias guards on the
     * URI the same way). The lookup status and uid/gid still get applied for
     * these requests in itk_post_perdir_config(). */
    if (r->proxyreq != PROXYREQ_NONE || r->uri[0] != '/') {
        return DECLINED;
    }

    res = itk_dbd_result_get(r, sconf, &got);

    /* Enforce the lookup status before doing anything else, so a failed
     * lookup (503) or a lookup without a match (404) is reported even when
     * the vhost has no DB-provided docroot. */
    status = itk_dbd_lookup_status(r, res);
    if (status != OK) {
        return status;
    }

    if (res == NULL || res->docroot == NULL) {
        return DECLINED; /* no DB docroot: core translates from DocumentRoot */
    }

    docroot = res->docroot;

    /* Refuse malformed or out-of-prefix roots before mapping anything. */
    status = itk_dbd_docroot_check(r, docroot, sconf->docroot_prefix);
    if (status != OK) {
        return status;
    }

    r->canonical_filename = apr_pcalloc(r->pool, 1);

    /* Join the docroot and the URI with exactly one '/': trim trailing
     * slashes from the root (the URI is known to start with '/'), then
     * concatenate. */
    p = docroot + strlen(docroot);
    while (p > docroot + 1 && p[-1] == '/') {
        --p;
    }
    r->filename = apr_pstrcat(r->pool,
                              apr_pstrndup(r->pool, docroot,
                                           (apr_size_t) (p - docroot)),
                              r->uri, NULL);

    ap_set_context_info(r, NULL, docroot);
    ap_set_document_root(r, docroot);

    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                  "itk: ITKConfigSQL: document root '%s' -> filename '%s'",
                  docroot, r->filename);

    return OK;
}


static const command_rec itk_cmds[] = {
AP_INIT_TAKE2("AssignUserID", assign_user_id, NULL, RSRC_CONF|ACCESS_CONF,
              "Tie a virtual host to a specific child process."),
AP_INIT_RAW_ARGS("AssignUserIDExpr", assign_user_id_expr, NULL, RSRC_CONF|ACCESS_CONF,
                 "Choose user ID given an expression. Will override AssignUserID."),
AP_INIT_RAW_ARGS("AssignGroupIDExpr", assign_group_id_expr, NULL, RSRC_CONF|ACCESS_CONF,
                 "Choose group ID given an expression. Will override AssignUserID."),
AP_INIT_TAKE2("LimitUIDRange", limit_uid_range, NULL, RSRC_CONF,
              "If seccomp v2 is available (Linux 3.5.0+), limit the process's possible "
              "uid to the given range (inclusive endpoints)"),
AP_INIT_TAKE2("LimitGIDRange", limit_gid_range, NULL, RSRC_CONF,
              "If seccomp v2 is available (Linux 3.5.0+), limit the process's possible "
              "primary gid to the given range (inclusive endpoints). "
              "Note that this does not restrict supplemental gids!"),
#if HAVE_LIBCAP
AP_INIT_FLAG("EnableCapabilities", enable_caps, NULL, RSRC_CONF,
             "Drop most root capabilities in the parent process, and instead run as "
             "the user given by the User/Group directives with some extra capabilities "
             "(in particular setuid). Somewhat more secure, but can cause problems "
             "when serving from NFS."),
#endif
AP_INIT_TAKE1("MaxClientsVHost", set_max_clients_vhost, NULL, RSRC_CONF,
              "Maximum number of children alive at the same time for this virtual host."),
AP_INIT_TAKE1("NiceValue", set_nice_value, NULL, RSRC_CONF|ACCESS_CONF,
              "Set nice value for the given vhost, from -20 (highest priority) to 19 (lowest priority)."),
AP_INIT_TAKE1("ITKConfigSQL", itk_config_sql, NULL, RSRC_CONF,
              "SQL SELECT returning per-vhost directives (uid, gid, user, "
              "group, DocumentRoot, NiceValue)"),
AP_INIT_TAKE2("ITKConfigParam", itk_config_param, NULL, RSRC_CONF,
              "Parameter expression (index, ap_expr) for ITKConfigSQL"),
AP_INIT_TAKE1("ITKConfigDocrootPrefix", itk_config_docroot_prefix, NULL, RSRC_CONF,
              "Absolute directory prefix that DB-provided DocumentRoot values "
              "must live under (defence in depth)"),
{ NULL }
};

/* == allocate a private per-dir config structure == */
static void *itk_create_dir_config(apr_pool_t *p, char *dummy)
{
    itk_per_dir_conf *c = (itk_per_dir_conf *)
        apr_pcalloc(p, sizeof(itk_per_dir_conf));
    c->uid = c->gid = -1;
    c->uid_expr = c->gid_expr = NULL;
    c->nice_value = UNSET_NICE_VALUE;
    return c;
}

/* == merge the parent per-dir config structure into ours == */
static void *itk_merge_dir_config(apr_pool_t *p, void *parent_ptr, void *child_ptr)
{
    itk_per_dir_conf *c = (itk_per_dir_conf *)
        itk_create_dir_config(p, NULL);
    itk_per_dir_conf *parent = (itk_per_dir_conf *) parent_ptr;
    itk_per_dir_conf *child = (itk_per_dir_conf *) child_ptr;

    if (child->username != NULL) {
      c->username = child->username;
      c->uid = child->uid;
      c->gid = child->gid;
    } else {
      c->username = parent->username;
      c->uid = parent->uid;
      c->gid = parent->gid;
    }
    if (child->uid_expr != NULL) {
      c->uid_expr = child->uid_expr;
    } else {
      c->uid_expr = parent->uid_expr;
    }
    if (child->gid_expr != NULL) {
      c->gid_expr = child->gid_expr;
    } else {
      c->gid_expr = parent->gid_expr;
    }
    if (child->nice_value != UNSET_NICE_VALUE) {
      c->nice_value = child->nice_value;
    } else {
      c->nice_value = parent->nice_value;
    }
    return c;
}

/* == allocate a private server config structure == */
static void *itk_create_server_config(apr_pool_t *p, server_rec *s)
{
    itk_server_conf *c = (itk_server_conf *)
        apr_pcalloc(p, sizeof(itk_server_conf));
    c->max_clients_vhost = -1;
    return c;
}

AP_DECLARE_MODULE(mpm_itk) = {
    STANDARD20_MODULE_STUFF,
    itk_create_dir_config,      /* create per-directory config structure */
    itk_merge_dir_config,       /* merge per-directory config structures */
    itk_create_server_config,   /* create per-server config structure */
    NULL,                       /* merge per-server config structures */
    itk_cmds,                   /* command apr_table_t */
    itk_hooks,                  /* register hooks */
};
