#define _GNU_SOURCE
#include <arpa/inet.h>
#include <signal.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define BUF_SIZE 65536
#define MAX_TEXT 12000

static const int cipher_table[26] = {
    14,16,19,15,20,13,29,25,17,24,18,10,32,
    22,33,21,34,35,37,47,38,46,27,60,26,48
};

static void send_all(int fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) { if (errno == EINTR) continue; return; }
        if (n == 0) return;
        sent += (size_t)n;
    }
}

static void send_response(int fd, const char *status, const char *type,
                          const char *body, size_t len) {
    char header[512];
    int n = snprintf(header, sizeof(header),
        "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        "Access-Control-Allow-Headers: Content-Type\r\n"
        "Connection: close\r\n\r\n", status, type, len);
    send_all(fd, header, (size_t)n);
    if (len) send_all(fd, body, len);
}

static void json_escape(const char *src, char *dst, size_t cap) {
    size_t j = 0;
    for (size_t i = 0; src[i] && j + 7 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') { dst[j++]='\\'; dst[j++]=(char)c; }
        else if (c == '\n') { dst[j++]='\\'; dst[j++]='n'; }
        else if (c == '\r') { dst[j++]='\\'; dst[j++]='r'; }
        else if (c == '\t') { dst[j++]='\\'; dst[j++]='t'; }
        else if (c < 0x20) { j += (size_t)snprintf(dst + j, 7, "\\u%04x", c); }
        else dst[j++]=(char)c;
    }
    dst[j] = '\0';
}

static int hex4(const char *p) {
    int v = 0;
    for (int i = 0; i < 4; i++) {
        char c = p[i];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= c - '0';
        else if (c >= 'a' && c <= 'f') v |= c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v |= c - 'A' + 10;
        else return -1;
    }
    return v;
}

static size_t put_utf8(char *out, unsigned cp) {
    if (cp < 0x80) { out[0] = (char)cp; return 1; }
    if (cp < 0x800) { out[0] = (char)(0xC0 | (cp >> 6)); out[1] = (char)(0x80 | (cp & 0x3F)); return 2; }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12)); out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F)); return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18)); out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F)); out[3] = (char)(0x80 | (cp & 0x3F)); return 4;
}

static int get_json_string(const char *body, const char *key, char *out, size_t cap) {
    char pattern[80];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    const char *p = strstr(body, pattern);
    if (!p) return 0;
    p = strchr(p + strlen(pattern), ':');
    if (!p) return 0;
    p++;
    while (*p && isspace((unsigned char)*p)) p++;
    if (*p != '"') return 0;
    p++;
    size_t j = 0;
    while (*p && *p != '"' && j + 1 < cap) {
        if (*p == '\\' && p[1] == 'u' && hex4(p + 2) >= 0 && j + 4 < cap) {
            unsigned cp = (unsigned)hex4(p + 2);
            p += 6;
            if (cp >= 0xD800 && cp <= 0xDBFF && p[0] == '\\' && p[1] == 'u' && hex4(p + 2) >= 0) {
                unsigned lo = (unsigned)hex4(p + 2);
                if (lo >= 0xDC00 && lo <= 0xDFFF) { cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00); p += 6; }
            }
            j += put_utf8(out + j, cp);
        } else if (*p == '\\' && p[1]) {
            p++;
            if (*p == 'n') out[j++] = '\n';
            else if (*p == 'r') out[j++] = '\r';
            else if (*p == 't') out[j++] = '\t';
            else out[j++] = *p;
            p++;
        } else out[j++] = *p++;
    }
    out[j] = '\0';
    return 1;
}

static int get_json_int(const char *body, const char *key, int *value) {
    char pattern[80];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    const char *p = strstr(body, pattern);
    if (!p) return 0;
    p = strchr(p + strlen(pattern), ':');
    if (!p) return 0;
    *value = atoi(p + 1);
    return 1;
}

static int code_to_letter(int code) {
    for (int i = 0; i < 26; i++)
        if (cipher_table[i] == code) return i;
    return -1;
}

/* Codes are concatenated without hyphens. Letters use codes 10..60 (+key),
   digits 0-9 use codes 61..70 (+key) so digits in the plaintext can never be
   confused with cipher codes. The key determines the fixed width (2 or 3
   digits) needed to split each uninterrupted run of encoded characters. */
#define DIGIT_BASE 61
#define MAX_BASE_CODE 70

static int code_width(int key) { return (MAX_BASE_CODE + key >= 100) ? 3 : 2; }

static void encrypt_text(const char *in, char *out, size_t cap, int key) {
    size_t j = 0;
    int width = code_width(key);
    for (size_t i = 0; in[i] && j + 8 < cap; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c >= 'a' && c <= 'z') c = (unsigned char)toupper(c);
        int base = -1;
        if (c >= 'A' && c <= 'Z') base = cipher_table[c - 'A'];
        else if (c >= '0' && c <= '9') base = DIGIT_BASE + (c - '0');
        if (base >= 0) {
            char token[16];
            snprintf(token, sizeof(token), "%0*d", width, base + key);
            size_t n = strlen(token);
            memcpy(out + j, token, n); j += n;
        } else {
            out[j++] = (char)c;
        }
    }
    out[j] = '\0';
}

static void decrypt_text(const char *in, char *out, size_t cap, int key) {
    size_t j = 0, i = 0, len = strlen(in);
    int width = code_width(key);
    while (i < len && j + 4 < cap) {
        if (isdigit((unsigned char)in[i])) {
            int code = 0, valid = ((size_t)width <= len - i);
            for (int k = 0; valid && k < width; k++) {
                if (!isdigit((unsigned char)in[i+k])) valid = 0;
                else code = code * 10 + (in[i+k] - '0');
            }
            if (!valid) { out[j++] = in[i++]; continue; }
            int base = code - key;
            int letter = code_to_letter(base);
            if (letter >= 0) out[j++] = (char)('A' + letter);
            else if (base >= DIGIT_BASE && base < DIGIT_BASE + 10) out[j++] = (char)('0' + (base - DIGIT_BASE));
            else { for (int k = 0; k < width; k++) out[j++] = in[i+k]; }
            i += (size_t)width;
        } else {
            out[j++] = in[i++];
        }
    }
    out[j] = '\0';
}

static void serve_file(int fd, const char *path) {
    const char *name = "index.html", *type = "text/html; charset=utf-8";
    if (strcmp(path, "/style.css") == 0) { name = "style.css"; type = "text/css; charset=utf-8"; }
    else if (strcmp(path, "/app.js") == 0) { name = "app.js"; type = "application/javascript; charset=utf-8"; }
    FILE *f = fopen(name, "rb");
    if (!f) {
        const char *msg = "Dosya bulunamadı.";
        send_response(fd, "404 Not Found", "text/plain; charset=utf-8", msg, strlen(msg));
        return;
    }
    char data[BUF_SIZE];
    size_t n = fread(data, 1, sizeof(data), f);
    fclose(f);
    send_response(fd, "200 OK", type, data, n);
}

static size_t read_request(int fd, char *req, size_t cap) {
    size_t total = 0, need = 0;
    char *body = NULL;
    while (total < cap - 1) {
        ssize_t n = recv(fd, req + total, cap - 1 - total, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        total += (size_t)n;
        req[total] = '\0';
        if (!body) {
            body = strstr(req, "\r\n\r\n");
            if (body) {
                body += 4;
                const char *cl = strcasestr(req, "\r\nContent-Length:");
                need = (cl && cl < body) ? strtoul(cl + 17, NULL, 10) : 0;
            }
        }
        if (body && total >= (size_t)(body - req) + need) break;
    }
    return total;
}

static void handle_client(int fd) {
    char req[BUF_SIZE];
    size_t got = read_request(fd, req, sizeof(req));
    if (got == 0) return;

    char method[16] = {0}, path[256] = {0};
    sscanf(req, "%15s %255s", method, path);

    if (strcmp(method, "OPTIONS") == 0) {
        send_response(fd, "204 No Content", "text/plain", "", 0);
        return;
    }

    if (strcmp(method, "POST") == 0 &&
        (strcmp(path, "/api/encrypt") == 0 || strcmp(path, "/api/decrypt") == 0)) {
        char *body = strstr(req, "\r\n\r\n");
        if (!body) {
            const char *err = "{\"error\":\"Geçersiz istek.\"}";
            send_response(fd, "400 Bad Request", "application/json; charset=utf-8", err, strlen(err));
            return;
        }
        body += 4;
        char input[MAX_TEXT+1] = {0}, output[MAX_TEXT*4+1] = {0}, escaped[MAX_TEXT*4+1] = {0};
        int key = 0;
        if (!get_json_string(body, "text", input, sizeof(input)) ||
            !get_json_int(body, "key", &key) || key < 0 || key > 900) {
            const char *err = "{\"error\":\"Metin veya anahtar geçersiz. Anahtar 0-900 arasında olmalı.\"}";
            send_response(fd, "400 Bad Request", "application/json; charset=utf-8", err, strlen(err));
            return;
        }
        if (strcmp(path, "/api/encrypt") == 0) encrypt_text(input, output, sizeof(output), key);
        else decrypt_text(input, output, sizeof(output), key);
        json_escape(output, escaped, sizeof(escaped));
        char response[MAX_TEXT*4+64];
        snprintf(response, sizeof(response), "{\"result\":\"%s\"}", escaped);
        send_response(fd, "200 OK", "application/json; charset=utf-8", response, strlen(response));
        return;
    }
    if (strcmp(method, "GET") == 0) { serve_file(fd, path); return; }
    const char *msg = "Not Found";
    send_response(fd, "404 Not Found", "text/plain", msg, strlen(msg));
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOLBF, 0);
    const char *env_port = getenv("PORT");
    int port = env_port ? atoi(env_port) : 8080;
    if (port <= 0 || port > 65535) port = 8080;

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) { perror("socket"); return 1; }
    int yes = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((unsigned short)port);

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); close(server_fd); return 1;
    }
    if (listen(server_fd, 16) < 0) { perror("listen"); close(server_fd); return 1; }
    printf("Sunucu %d portunda çalışıyor.\n", port);
    while (1) {
        int client = accept(server_fd, NULL, NULL);
        if (client < 0) { if (errno == EINTR) continue; perror("accept"); continue; }
        struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        handle_client(client);
        close(client);
    }
    close(server_fd);
    return 0;
}
