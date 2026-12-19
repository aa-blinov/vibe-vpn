/*
 * vibe-vpn-ui — small GTK4 front-end for the vibe-vpn client.
 *
 * Deliberately thin, like its Windows sibling: the tunnel itself is
 * always vibe-vpn.exe/the vibe-vpn binary. This window picks a client
 * config, connects either through the systemd unit vibe-vpn-client
 * (when installed) or by spawning the client with pkexec, asks the
 * running client to stop over its ctl unix socket, polls that socket
 * for status, and can open an ssh session through `vibe-vpn ssh` in a
 * terminal window.
 */
#define _GNU_SOURCE

#include <gtk/gtk.h>
#include <spawn.h>
#include <stdarg.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern char **environ;

typedef struct {
    GtkWidget *window;
    GtkWidget *config_entry;
    GtkWidget *server_label;
    GtkWidget *ctl_label;
    GtkWidget *status_dot;
    GtkWidget *status_label;
    GtkWidget *service_label;
    GtkWidget *stats_label;
    GtkWidget *ssh_entry;
    GtkTextView *log_view;
    char *vibe_exe;      /* resolved path or bare name for PATH lookup */
    char *ctl_path;      /* from config, may be NULL */
    char *config_path;   /* snapshot used by the current actions */
    gboolean refreshing;
} App;

static void log_msg(App *app, const char *fmt, ...)
{
    va_list ap;
    char buf[1024];
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    GtkTextBuffer *bufGtk = gtk_text_view_get_buffer(app->log_view);
    GtkTextIter end;
    gtk_text_buffer_get_end_iter(bufGtk, &end);
    gtk_text_buffer_insert(bufGtk, &end, buf, -1);
    gtk_text_buffer_insert(bufGtk, &end, "\n", -1);
    gtk_text_view_scroll_to_mark(app->log_view,
        gtk_text_buffer_get_insert(bufGtk), 0.0, false, 0.0, 1.0);
}

/* --- config sniffing (the real parser is vibe-vpn itself) --- */

static char *trim_dup(const char *s)
{
    while (*s == ' ' || *s == '\t')
        s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n'))
        n--;
    char *out = g_strndup(s, n);
    size_t m = strlen(out);
    if (m >= 2 && ((out[0] == '"' && out[m - 1] == '"') ||
                   (out[0] == '\'' && out[m - 1] == '\''))) {
        out[m - 1] = '\0';
        memmove(out, out + 1, m - 1);
    }
    return out;
}

static void load_config_labels(App *app)
{
    free(app->ctl_path);
    app->ctl_path = NULL;
    free(app->config_path);
    app->config_path = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->config_entry)));

    const char *server = "—";
    char *server_buf = NULL, *ctl_buf = NULL;
    FILE *f = fopen(app->config_path, "r");
    if (f) {
        char line[1024];
        while (fgets(line, sizeof(line), f)) {
            char *t = trim_dup(line);
            if (t[0] == '#' || t[0] == '\0') {
                g_free(t);
                continue;
            }
            if (strncmp(t, "server:", 7) == 0) {
                free(server_buf);
                server_buf = trim_dup(t + 7);
            } else if (strncmp(t, "ctl:", 4) == 0) {
                free(ctl_buf);
                ctl_buf = trim_dup(t + 4);
            }
            g_free(t);
        }
        fclose(f);
    }
    if (server_buf)
        server = server_buf;
    char *label = g_strdup_printf("server: %s", server);
    gtk_label_set_text(GTK_LABEL(app->server_label), label);
    g_free(label);
    label = g_strdup_printf("ctl: %s", ctl_buf ? ctl_buf : "—");
    gtk_label_set_text(GTK_LABEL(app->ctl_label), label);
    g_free(label);
    app->ctl_path = ctl_buf; /* ownership moved */
    free(server_buf);
}

/* --- ctl unix socket (same protocol as `vibe-vpn status`) --- */

static bool ctl_request(App *app, const char *request, char *out, size_t outsz)
{
    if (!app->ctl_path || strlen(app->ctl_path) >= sizeof(((struct sockaddr_un *)0)->sun_path))
        return false;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return false;
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, app->ctl_path, sizeof(addr.sun_path) - 1);

    bool ok = false;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
        write(fd, request, strlen(request)) >= 0) {
        ssize_t n = read(fd, out, outsz - 1);
        if (n >= 0) {
            out[n] = '\0';
            ok = true;
        }
    }
    close(fd);
    return ok;
}

static bool status_field(const char *text, const char *key, char *out, size_t outsz)
{
    char pat[64];
    snprintf(pat, sizeof(pat), "%s=", key);
    const char *p = strstr(text, pat);
    if (!p)
        return false;
    p += strlen(pat);
    size_t i = 0;
    while (p[i] && p[i] != ' ' && p[i] != '\n' && p[i] != '\r' && i + 1 < outsz) {
        out[i] = p[i];
        i++;
    }
    out[i] = '\0';
    return i > 0;
}

static void set_disconnected(App *app)
{
    gtk_label_set_markup(GTK_LABEL(app->status_dot),
                         "<span foreground=\"#808080\">●</span>");
    gtk_label_set_text(GTK_LABEL(app->status_label), "disconnected");
    gtk_label_set_text(GTK_LABEL(app->stats_label), "");
}

static void service_state_label(App *app)
{
    char *out = NULL;
    int status = 0;
    if (g_spawn_command_line_sync("systemctl is-active vibe-vpn-client",
                                  &out, NULL, &status, NULL) && out) {
        if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
            gtk_label_set_text(GTK_LABEL(app->service_label), "service: active");
        else if (strstr(out, "inactive") || strstr(out, "failed"))
            gtk_label_set_text(GTK_LABEL(app->service_label), "service: inactive");
        else
            gtk_label_set_text(GTK_LABEL(app->service_label), "service: not found");
    } else {
        gtk_label_set_text(GTK_LABEL(app->service_label), "service: n/a");
    }
    g_free(out);
}

static gboolean refresh_status(gpointer data)
{
    App *app = data;
    if (app->refreshing || !app->ctl_path)
        return G_SOURCE_CONTINUE;
    app->refreshing = TRUE;

    service_state_label(app);

    char reply[4096];
    if (!ctl_request(app, "status\n", reply, sizeof(reply))) {
        set_disconnected(app);
        app->refreshing = FALSE;
        return G_SOURCE_CONTINUE;
    }
    char txp[32] = "—", txb[32] = "—", rxp[32] = "—", rxb[32] = "—";
    char rtt[32] = "—", hs[32] = "—", rc[32] = "—", rk[32] = "—", dr[32] = "—";
    status_field(reply, "tx_pkts", txp, sizeof(txp));
    status_field(reply, "tx_bytes", txb, sizeof(txb));
    status_field(reply, "rx_pkts", rxp, sizeof(rxp));
    status_field(reply, "rx_bytes", rxb, sizeof(rxb));
    status_field(reply, "rtt", rtt, sizeof(rtt));
    status_field(reply, "handshakes", hs, sizeof(hs));
    status_field(reply, "reconnects", rc, sizeof(rc));
    status_field(reply, "rekeys", rk, sizeof(rk));
    status_field(reply, "dropped", dr, sizeof(dr));

    gtk_label_set_markup(GTK_LABEL(app->status_dot),
                         "<span foreground=\"#30d158\">●</span>");
    gtk_label_set_text(GTK_LABEL(app->status_label), "connected");
    char *stats = g_strdup_printf(
        "tx %s pkts / %s B    rx %s pkts / %s B\n"
        "rtt %s    handshakes %s    reconnects %s    rekeys %s    dropped %s",
        txp, txb, rxp, rxb, rtt, hs, rc, rk, dr);
    gtk_label_set_text(GTK_LABEL(app->stats_label), stats);
    g_free(stats);
    app->refreshing = FALSE;
    return G_SOURCE_CONTINUE;
}

/* --- process spawning --- */

/* Spawn argv detached (new session), stdout+stderr appended to logpath. */
static bool spawn_detached(char **argv, const char *logpath)
{
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0)
        return false;
    const int logfd = 42;
    posix_spawn_file_actions_addopen(&actions, logfd, logpath,
                                     O_WRONLY | O_CREAT | O_APPEND, 0600);
    posix_spawn_file_actions_adddup2(&actions, logfd, STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, logfd, STDERR_FILENO);
    posix_spawn_file_actions_addclose(&actions, logfd);

    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID);

    pid_t pid;
    int rc = posix_spawnp(&pid, argv[0], &actions, &attr, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attr);
    if (rc != 0) {
        errno = rc;
        return false;
    }
    return true;
}

/*
 * Prefix argv with pkexec when not root and pkexec exists (GUI auth).
 * Always returns a heap copy the caller frees with g_free (the strings
 * themselves stay shared with the caller's originals).
 */
static char **maybe_pkexec(char **argv)
{
    bool elev = geteuid() != 0 &&
                g_file_test("/usr/bin/pkexec", G_FILE_TEST_IS_EXECUTABLE);
    size_t n = 0;
    while (argv[n])
        n++;
    char **res = g_new(char *, n + 2);
    size_t i = 0;
    if (elev)
        res[i++] = "/usr/bin/pkexec";
    for (size_t j = 0; j < n; j++)
        res[i++] = argv[j];
    res[i] = NULL;
    return res;
}

static bool unit_exists(void)
{
    return g_file_test("/usr/lib/systemd/system/vibe-vpn-client.service", G_FILE_TEST_EXISTS) ||
           g_file_test("/etc/systemd/system/vibe-vpn-client.service", G_FILE_TEST_EXISTS);
}

static char *client_log_path(App *app)
{
    if (app->ctl_path) {
        return g_strdup_printf("%s.log", app->ctl_path);
    }
    return g_strdup_printf("%s.log", app->config_path ? app->config_path : "vibe-vpn-ui");
}

static void on_connect(GtkButton *btn, gpointer data)
{
    (void)btn;
    App *app = data;
    char *logpath = client_log_path(app);
    char **argv = NULL;

    if (unit_exists()) {
        argv = maybe_pkexec((char *[]){"systemctl", "start", "vibe-vpn-client", NULL});
        log_msg(app, "connect: systemctl start vibe-vpn-client (log %s)", logpath);
    } else {
        argv = maybe_pkexec((char *[]){app->vibe_exe, "client", "--config",
                                       app->config_path, NULL});
        log_msg(app, "connect: %s client --config %s (log %s)",
                app->vibe_exe, app->config_path, logpath);
    }
    if (!spawn_detached(argv, logpath))
        log_msg(app, "connect failed to spawn: %s", g_strerror(errno));
    g_free(argv);
    g_free(logpath);
}

static void on_disconnect(GtkButton *btn, gpointer data)
{
    (void)btn;
    App *app = data;
    char reply[256];
    if (ctl_request(app, "stop\n", reply, sizeof(reply)))
        log_msg(app, "stop sent: %s", reply);
    else
        log_msg(app, "stop failed (already disconnected?)");
    refresh_status(app);
}

static void on_disable_service(GtkButton *btn, gpointer data)
{
    (void)btn;
    App *app = data;
    char **argv = maybe_pkexec((char *[]){"systemctl", "disable", "--now",
                                          "vibe-vpn-client", NULL});
    char *logpath = client_log_path(app);
    log_msg(app, "disable service vibe-vpn-client (log %s)", logpath);
    if (!spawn_detached(argv, logpath))
        log_msg(app, "disable failed to spawn: %s", g_strerror(errno));
    g_free(argv);
    g_free(logpath);
}

static void child_done(GPid pid, int status, gpointer data)
{
    (void)pid;
    (void)status;
    g_strfreev((char **)data);
}

static const char *find_terminal(void)
{
    const char *env = g_getenv("TERMINAL");
    if (env && g_find_program_in_path(env))
        return env;
    static const char *candidates[] = {
        "gnome-terminal", "kgx", "xfce4-terminal", "konsole", "xterm", NULL,
    };
    for (int i = 0; candidates[i]; i++) {
        if (g_find_program_in_path(candidates[i]))
            return candidates[i];
    }
    return NULL;
}

static void on_ssh(GtkButton *btn, gpointer data)
{
    (void)btn;
    App *app = data;
    const char *target = gtk_editable_get_text(GTK_EDITABLE(app->ssh_entry));
    if (!target[0] || target[0] == '-' || strpbrk(target, " \t\r\n")) {
        log_msg(app, "invalid ssh target: %s", target);
        return;
    }
    const char *term = find_terminal();
    if (!term) {
        log_msg(app, "no terminal found (looked for $TERMINAL, gnome-terminal, kgx, xfce4-terminal, konsole, xterm)");
        return;
    }
    /* gnome-terminal/kgx take the command after --, the others after -e. */
    bool dashdash = strstr(term, "gnome-terminal") || strcmp(term, "kgx") == 0;
    char **argv = g_new(char *, 8);
    int n = 0;
    argv[n++] = (char *)term;
    argv[n++] = dashdash ? "--" : "-e";
    argv[n++] = app->vibe_exe;
    argv[n++] = "ssh";
    argv[n++] = "-config";
    argv[n++] = app->config_path;
    argv[n++] = "--"; /* consumed by vibe-vpn's own flag parser */
    argv[n++] = (char *)target;
    argv[n] = NULL;
    GPid pid;
    GError *err = NULL;
    if (!g_spawn_async(NULL, argv, NULL, G_SPAWN_DO_NOT_REAP_CHILD, NULL, NULL, &pid, &err)) {
        log_msg(app, "ssh: cannot start %s: %s", term, err ? err->message : "?");
        g_clear_error(&err);
        g_strfreev(argv);
        return;
    }
    g_child_watch_add(pid, child_done, argv);
    log_msg(app, "ssh started in %s: %s", term, target);
}

static void browse_response(GtkNativeDialog *d, int response, gpointer data)
{
    App *app = data;
    if (response == GTK_RESPONSE_ACCEPT) {
        GFile *f = gtk_file_chooser_get_file(GTK_FILE_CHOOSER(d));
        if (f) {
            char *path = g_file_get_path(f);
            gtk_editable_set_text(GTK_EDITABLE(app->config_entry), path);
            g_free(path);
            g_object_unref(f);
        }
    }
    g_object_unref(d);
}

static void on_browse(GtkButton *btn, gpointer data)
{
    (void)btn;
    App *app = data;
    GtkFileChooserNative *dlg = gtk_file_chooser_native_new(
        "Select client.yaml", GTK_WINDOW(app->window), GTK_FILE_CHOOSER_ACTION_OPEN,
        "_Open", "_Cancel");
    GtkFileFilter *filter = gtk_file_filter_new();
    gtk_file_filter_set_name(filter, "vibe-vpn client config (*.yaml)");
    gtk_file_filter_add_pattern(filter, "*.yaml");
    gtk_file_filter_add_pattern(filter, "*.yml");
    gtk_file_chooser_add_filter(GTK_FILE_CHOOSER(dlg), filter);
    gtk_native_dialog_set_modal(GTK_NATIVE_DIALOG(dlg), TRUE);
    g_signal_connect(dlg, "response", G_CALLBACK(browse_response), app);
    gtk_native_dialog_show(GTK_NATIVE_DIALOG(dlg));
}

static char *resolve_vibe_exe(void)
{
    char exe[4096];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (n > 0) {
        exe[n] = '\0';
        char *dir = g_path_get_dirname(exe);
        char *cand = g_build_filename(dir, "vibe-vpn", NULL);
        g_free(dir);
        if (g_file_test(cand, G_FILE_TEST_IS_EXECUTABLE))
            return cand;
        g_free(cand);
    }
    return g_strdup("vibe-vpn"); /* PATH lookup via posix_spawnp */
}

static const char *default_config_path(void)
{
    const char *xdg = g_getenv("XDG_CONFIG_HOME");
    char *home_dir = xdg && xdg[0]
        ? g_build_filename(xdg, "vibe-vpn", "client.yaml", NULL)
        : g_build_filename(g_get_home_dir(), ".config", "vibe-vpn", "client.yaml", NULL);
    static char *cached = NULL;
    if (g_file_test(home_dir, G_FILE_TEST_EXISTS))
        cached = home_dir;
    else if (g_file_test("/etc/vibe-vpn/client.yaml", G_FILE_TEST_EXISTS)) {
        g_free(home_dir);
        cached = g_strdup("/etc/vibe-vpn/client.yaml");
    } else {
        cached = home_dir;
    }
    return cached;
}

static void activate(GtkApplication *gtkapp, gpointer data)
{
    (void)data;
    App *app = g_new0(App, 1);
    app->vibe_exe = resolve_vibe_exe();

    app->window = gtk_application_window_new(gtkapp);
    gtk_window_set_title(GTK_WINDOW(app->window), "vibe-vpn");
    gtk_window_set_default_size(GTK_WINDOW(app->window), 560, 480);

    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_start(root, 12);
    gtk_widget_set_margin_end(root, 12);
    gtk_widget_set_margin_top(root, 12);
    gtk_widget_set_margin_bottom(root, 12);
    gtk_window_set_child(GTK_WINDOW(app->window), root);

    GtkWidget *title = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(title), "<b>vibe-vpn client</b>");
    gtk_label_set_xalign(GTK_LABEL(title), 0);
    gtk_box_append(GTK_BOX(root), title);

    GtkWidget *cfg_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    app->config_entry = gtk_entry_new();
    gtk_editable_set_text(GTK_EDITABLE(app->config_entry), default_config_path());
    gtk_entry_set_placeholder_text(GTK_ENTRY(app->config_entry), "client.yaml");
    gtk_widget_set_hexpand(app->config_entry, TRUE);
    g_signal_connect_swapped(app->config_entry, "changed",
                             G_CALLBACK(load_config_labels), app);
    GtkWidget *browse = gtk_button_new_with_label("Browse...");
    g_signal_connect(browse, "clicked", G_CALLBACK(on_browse), app);
    gtk_box_append(GTK_BOX(cfg_row), app->config_entry);
    gtk_box_append(GTK_BOX(cfg_row), browse);
    gtk_box_append(GTK_BOX(root), cfg_row);

    app->server_label = gtk_label_new("server: —");
    app->ctl_label = gtk_label_new("ctl: —");
    gtk_label_set_xalign(GTK_LABEL(app->server_label), 0);
    gtk_label_set_xalign(GTK_LABEL(app->ctl_label), 0);
    gtk_box_append(GTK_BOX(root), app->server_label);
    gtk_box_append(GTK_BOX(root), app->ctl_label);

    GtkWidget *status_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    app->status_dot = gtk_label_new("●");
    gtk_label_set_markup(GTK_LABEL(app->status_dot),
                         "<span foreground=\"#808080\">●</span>");
    app->status_label = gtk_label_new("unknown");
    app->service_label = gtk_label_new("");
    gtk_box_append(GTK_BOX(status_row), app->status_dot);
    gtk_box_append(GTK_BOX(status_row), app->status_label);
    gtk_box_append(GTK_BOX(status_row), app->service_label);
    gtk_box_append(GTK_BOX(root), status_row);

    app->stats_label = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(app->stats_label), 0);
    gtk_widget_add_css_class(app->stats_label, "monospace");
    gtk_box_append(GTK_BOX(root), app->stats_label);

    GtkWidget *btn_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *connect = gtk_button_new_with_label("Connect");
    GtkWidget *disconnect = gtk_button_new_with_label("Disconnect");
    GtkWidget *disable = gtk_button_new_with_label("Disable service");
    g_signal_connect(connect, "clicked", G_CALLBACK(on_connect), app);
    g_signal_connect(disconnect, "clicked", G_CALLBACK(on_disconnect), app);
    g_signal_connect(disable, "clicked", G_CALLBACK(on_disable_service), app);
    gtk_box_append(GTK_BOX(btn_row), connect);
    gtk_box_append(GTK_BOX(btn_row), disconnect);
    gtk_box_append(GTK_BOX(btn_row), disable);
    gtk_box_append(GTK_BOX(root), btn_row);

    GtkWidget *ssh_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    app->ssh_entry = gtk_entry_new();
    gtk_editable_set_text(GTK_EDITABLE(app->ssh_entry), "ubuntu@10.77.0.1");
    gtk_widget_set_hexpand(app->ssh_entry, TRUE);
    GtkWidget *ssh_btn = gtk_button_new_with_label("SSH");
    g_signal_connect(ssh_btn, "clicked", G_CALLBACK(on_ssh), app);
    gtk_box_append(GTK_BOX(ssh_row), app->ssh_entry);
    gtk_box_append(GTK_BOX(ssh_row), ssh_btn);
    gtk_box_append(GTK_BOX(root), ssh_row);

    GtkWidget *scrolled = gtk_scrolled_window_new();
    gtk_widget_set_vexpand(scrolled, TRUE);
    app->log_view = GTK_TEXT_VIEW(gtk_text_view_new());
    gtk_text_view_set_editable(app->log_view, FALSE);
    gtk_text_view_set_monospace(app->log_view, TRUE);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scrolled),
                                  GTK_WIDGET(app->log_view));
    gtk_box_append(GTK_BOX(root), scrolled);

    load_config_labels(app);
    log_msg(app, "vibe-vpn binary: %s", app->vibe_exe);
    refresh_status(app);
    g_timeout_add(2000, refresh_status, app);

    gtk_window_present(GTK_WINDOW(app->window));
}

int main(int argc, char **argv)
{
    GtkApplication *app = gtk_application_new("com.vibevpn.client",
                                              G_APPLICATION_DEFAULT_FLAGS);
    g_signal_connect(app, "activate", G_CALLBACK(activate), NULL);
    int status = g_application_run(G_APPLICATION(app), argc, argv);
    g_object_unref(app);
    return status;
}
