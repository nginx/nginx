
/*
 * Copyright (C) Ievgen Bondarenko
 * Copyright (C) Nginx, Inc.
 */


#include <ngx_config.h>
#include <ngx_core.h>

#include <linux/landlock.h>
#include <sys/prctl.h>
#include <sys/syscall.h>


#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER       (1ULL << 13)
#endif

#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE    (1ULL << 14)
#endif

#ifndef LANDLOCK_ACCESS_FS_IOCTL_DEV
#define LANDLOCK_ACCESS_FS_IOCTL_DEV   (1ULL << 15)
#endif


#define NGX_LANDLOCK_ACCESS_V1                                               \
    (LANDLOCK_ACCESS_FS_EXECUTE                                              \
     |LANDLOCK_ACCESS_FS_WRITE_FILE                                          \
     |LANDLOCK_ACCESS_FS_READ_FILE                                           \
     |LANDLOCK_ACCESS_FS_READ_DIR                                            \
     |LANDLOCK_ACCESS_FS_REMOVE_DIR                                          \
     |LANDLOCK_ACCESS_FS_REMOVE_FILE                                         \
     |LANDLOCK_ACCESS_FS_MAKE_CHAR                                           \
     |LANDLOCK_ACCESS_FS_MAKE_DIR                                            \
     |LANDLOCK_ACCESS_FS_MAKE_REG                                            \
     |LANDLOCK_ACCESS_FS_MAKE_SOCK                                           \
     |LANDLOCK_ACCESS_FS_MAKE_FIFO                                           \
     |LANDLOCK_ACCESS_FS_MAKE_BLOCK                                          \
     |LANDLOCK_ACCESS_FS_MAKE_SYM)

#define NGX_LANDLOCK_ACCESS_READ                                             \
    (LANDLOCK_ACCESS_FS_READ_FILE                                            \
     |LANDLOCK_ACCESS_FS_READ_DIR)

#define NGX_LANDLOCK_ACCESS_WRITE                                            \
    (LANDLOCK_ACCESS_FS_WRITE_FILE                                           \
     |LANDLOCK_ACCESS_FS_REMOVE_DIR                                          \
     |LANDLOCK_ACCESS_FS_REMOVE_FILE                                         \
     |LANDLOCK_ACCESS_FS_MAKE_DIR                                            \
     |LANDLOCK_ACCESS_FS_MAKE_REG                                            \
     |LANDLOCK_ACCESS_FS_REFER                                               \
     |LANDLOCK_ACCESS_FS_TRUNCATE)

/* the access rights that can be granted for a file that is not a directory */

#define NGX_LANDLOCK_ACCESS_FILE                                             \
    (LANDLOCK_ACCESS_FS_EXECUTE                                              \
     |LANDLOCK_ACCESS_FS_WRITE_FILE                                          \
     |LANDLOCK_ACCESS_FS_READ_FILE                                           \
     |LANDLOCK_ACCESS_FS_TRUNCATE                                            \
     |LANDLOCK_ACCESS_FS_IOCTL_DEV)


static ngx_int_t ngx_landlock_add_path(ngx_cycle_t *cycle, int ruleset,
    u_char *name, uint64_t access);
static ngx_int_t ngx_landlock_add_open_files(ngx_cycle_t *cycle, int ruleset,
    uint64_t access);


ngx_int_t
ngx_landlock_restrict(ngx_cycle_t *cycle)
{
    int                               abi, ruleset;
    uint64_t                          ro, rw;
    ngx_uint_t                        i;
    ngx_path_t                      **temp;
    ngx_core_conf_t                  *ccf;
    ngx_landlock_path_t              *path;
    struct landlock_ruleset_attr      attr;

    ccf = (ngx_core_conf_t *) ngx_get_conf(cycle->conf_ctx, ngx_core_module);

    if (ccf->landlock_paths.nelts == 0) {
        return NGX_OK;
    }

    abi = (int) syscall(SYS_landlock_create_ruleset, NULL, 0,
                        LANDLOCK_CREATE_RULESET_VERSION);

    if (abi == -1) {

        /*
         * ENOSYS if the kernel was built without Landlock,
         * EOPNOTSUPP if Landlock is disabled at boot time,
         * EPERM if a seccomp filter does not allow the system call
         */

        if (ngx_errno == NGX_ENOSYS
            || ngx_errno == EOPNOTSUPP
            || ngx_errno == NGX_EPERM)
        {
            ngx_log_error(NGX_LOG_NOTICE, cycle->log, ngx_errno,
                          "Landlock is not available, "
                          "\"landlock_path\" is ignored");
            return NGX_OK;
        }

        ngx_log_error(NGX_LOG_EMERG, cycle->log, ngx_errno,
                      "landlock_create_ruleset() failed");
        return NGX_ERROR;
    }

    ngx_memzero(&attr, sizeof(struct landlock_ruleset_attr));

    attr.handled_access_fs = NGX_LANDLOCK_ACCESS_V1;

    if (abi >= 2) {
        attr.handled_access_fs |= LANDLOCK_ACCESS_FS_REFER;
    }

    if (abi >= 3) {
        attr.handled_access_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }

    if (abi >= 5) {
        attr.handled_access_fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }

    /*
     * only the first field is passed, so that the network and scope
     * restrictions of newer kernels are left as they are
     */

    ruleset = (int) syscall(SYS_landlock_create_ruleset, &attr,
                            sizeof(attr.handled_access_fs), 0);

    if (ruleset == -1) {
        ngx_log_error(NGX_LOG_EMERG, cycle->log, ngx_errno,
                      "landlock_create_ruleset() failed");
        return NGX_ERROR;
    }

    ro = NGX_LANDLOCK_ACCESS_READ;
    rw = (NGX_LANDLOCK_ACCESS_READ|NGX_LANDLOCK_ACCESS_WRITE)
         & attr.handled_access_fs;

    path = ccf->landlock_paths.elts;

    for (i = 0; i < ccf->landlock_paths.nelts; i++) {
        if (ngx_landlock_add_path(cycle, ruleset, path[i].name.data,
                                  path[i].write ? rw : ro)
            != NGX_OK)
        {
            goto failed;
        }
    }

    /* cache and temporary files */

    temp = cycle->paths.elts;

    for (i = 0; i < cycle->paths.nelts; i++) {
        if (ngx_landlock_add_path(cycle, ruleset, temp[i]->name.data, rw)
            != NGX_OK)
        {
            goto failed;
        }
    }

    if (ngx_landlock_add_open_files(cycle, ruleset,
                                    LANDLOCK_ACCESS_FS_WRITE_FILE)
        != NGX_OK)
    {
        goto failed;
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1) {
        ngx_log_error(NGX_LOG_EMERG, cycle->log, ngx_errno,
                      "prctl(PR_SET_NO_NEW_PRIVS) failed");
        goto failed;
    }

    if (syscall(SYS_landlock_restrict_self, ruleset, 0) == -1) {
        ngx_log_error(NGX_LOG_EMERG, cycle->log, ngx_errno,
                      "landlock_restrict_self() failed");
        goto failed;
    }

    if (close(ruleset) == -1) {
        ngx_log_error(NGX_LOG_ALERT, cycle->log, ngx_errno,
                      "close() landlock ruleset failed");
    }

    ngx_log_debug1(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                   "landlock abi:%d", abi);

    return NGX_OK;

failed:

    if (close(ruleset) == -1) {
        ngx_log_error(NGX_LOG_ALERT, cycle->log, ngx_errno,
                      "close() landlock ruleset failed");
    }

    return NGX_ERROR;
}


static ngx_int_t
ngx_landlock_add_path(ngx_cycle_t *cycle, int ruleset, u_char *name,
    uint64_t access)
{
    int                                fd;
    struct stat                        sb;
    struct landlock_path_beneath_attr  attr;

    fd = open((char *) name, O_PATH|O_CLOEXEC);

    if (fd == -1) {

        /* the path is left out, so it can not be accessed */

        ngx_log_error(NGX_LOG_ALERT, cycle->log, ngx_errno,
                      "open() \"%s\" failed, no access is allowed", name);
        return NGX_OK;
    }

    if (fstat(fd, &sb) == -1) {
        ngx_log_error(NGX_LOG_EMERG, cycle->log, ngx_errno,
                      "fstat() \"%s\" failed", name);
        goto failed;
    }

    if (!S_ISDIR(sb.st_mode)) {
        access &= NGX_LANDLOCK_ACCESS_FILE;
    }

    ngx_memzero(&attr, sizeof(struct landlock_path_beneath_attr));

    attr.allowed_access = access;
    attr.parent_fd = fd;

    if (syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH,
                &attr, 0)
        == -1)
    {
        ngx_log_error(NGX_LOG_EMERG, cycle->log, ngx_errno,
                      "landlock_add_rule() \"%s\" failed", name);
        goto failed;
    }

    if (close(fd) == -1) {
        ngx_log_error(NGX_LOG_ALERT, cycle->log, ngx_errno,
                      "close() \"%s\" failed", name);
    }

    return NGX_OK;

failed:

    if (close(fd) == -1) {
        ngx_log_error(NGX_LOG_ALERT, cycle->log, ngx_errno,
                      "close() \"%s\" failed", name);
    }

    return NGX_ERROR;
}


/*
 * A worker process reopens its log files by name after the master process
 * has created them, so it must be able to write to files in the directories
 * of the log files.  It can not create or delete files there.
 */

static ngx_int_t
ngx_landlock_add_open_files(ngx_cycle_t *cycle, int ruleset, uint64_t access)
{
    u_char            *p, *last, *dir;
    ngx_uint_t         i;
    ngx_list_part_t   *part;
    ngx_open_file_t   *file;

    part = &cycle->open_files.part;
    file = part->elts;

    for (i = 0; /* void */ ; i++) {

        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            file = part->elts;
            i = 0;
        }

        if (file[i].name.len == 0) {
            continue;
        }

        last = file[i].name.data + file[i].name.len;

        for (p = last - 1; p > file[i].name.data; p--) {
            if (*p == '/') {
                break;
            }
        }

        if (*p != '/') {
            continue;
        }

        if (p == file[i].name.data) {
            p++;
        }

        dir = ngx_pnalloc(cycle->pool, p - file[i].name.data + 1);
        if (dir == NULL) {
            return NGX_ERROR;
        }

        ngx_cpystrn(dir, file[i].name.data, p - file[i].name.data + 1);

        if (ngx_landlock_add_path(cycle, ruleset, dir, access) != NGX_OK) {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}
