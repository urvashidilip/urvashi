#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <ctype.h>
#include <errno.h>

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <arpa/inet.h>
#include <netdb.h>

#define MAX_URL_LEN          256
#define MAX_HOST_LEN         256
#define TRUE                 1
#define FALSE                0

/* -----------------------------------------
 * Function Prototypes
 * ----------------------------------------- */
int parse_and_validate_url(const char *url,
                           char *host_out,
                           size_t host_out_size,
                           int *port_out);

int resolve_dns_ipv4(const char *hostname,
                     char *ip_out,
                     size_t ip_out_size);

int perform_raw_icmp_ping(const char *ip_address);

unsigned short compute_icmp_checksum(unsigned short *data, int length);

/* -----------------------------------------
 * main()
 * ----------------------------------------- */
int main(void)
{
    char input_url[MAX_URL_LEN];
    char parsed_hostname[MAX_HOST_LEN];
    char resolved_ip[INET_ADDRSTRLEN];
    int  extracted_port;

    printf("Enter URL: ");
    if (fgets(input_url, sizeof(input_url), stdin) == NULL) {
        fprintf(stderr, "[ERROR] Failed to read input.\n");
        return EXIT_FAILURE;
    }

    /* Remove newline */
    input_url[strcspn(input_url, "\n")] = '\0';

    if (strlen(input_url) == 0) {
        fprintf(stderr, "[ERROR] Empty URL.\n");
        return EXIT_FAILURE;
    }

    if (!parse_and_validate_url(input_url,
                                parsed_hostname,
                                sizeof(parsed_hostname),
                                &extracted_port))
    {
        fprintf(stderr, "[ERROR] URL validation failed.\n");
        return EXIT_FAILURE;
    }

    printf("[INFO] URL is syntactically valid.\n");
    printf("[INFO] Hostname: %s\n", parsed_hostname);
    printf("[INFO] Port    : %d\n", extracted_port);

    if (!resolve_dns_ipv4(parsed_hostname,
                          resolved_ip,
                          sizeof(resolved_ip)))
    {
        fprintf(stderr, "[ERROR] DNS resolution failed for '%s'.\n",
                parsed_hostname);
        return EXIT_FAILURE;
    }

    printf("[INFO] Resolved IP: %s\n", resolved_ip);

    int reachable = perform_raw_icmp_ping(resolved_ip);

    if (reachable == 1) {
        printf("[SUCCESS] Host %s is reachable via ICMP.\n", resolved_ip);
    }
    else if (reachable == 0) {
        printf("[FAILED] Host %s is NOT reachable via ICMP (timeout or error).\n",
               resolved_ip);
    }
    else {
        printf("[ERROR] ICMP check could not be performed (permission or socket error).\n");
    }

    return EXIT_SUCCESS;
}

/* -----------------------------------------
 * URL parsing + validation
 * Accepts http / https / ftp
 * ----------------------------------------- */
int parse_and_validate_url(const char *url,
                           char *host_out,
                           size_t host_out_size,
                           int *port_out)
{
    const char *scheme_separator = strstr(url, "://");
    char scheme_buffer[8];
    const char *host_begin;
    const char *host_end;
    int default_port = 0;
    size_t scheme_len;
    size_t hostname_len;
    size_t i;

    if (!scheme_separator) {
        fprintf(stderr, "[VALIDATION] '://' missing in URL.\n");
        return FALSE;
    }

    scheme_len = (size_t)(scheme_separator - url);
    if (scheme_len == 0 || scheme_len >= sizeof(scheme_buffer)) {
        fprintf(stderr, "[VALIDATION] Invalid or too long scheme.\n");
        return FALSE;
    }

    memcpy(scheme_buffer, url, scheme_len);
    scheme_buffer[scheme_len] = '\0';

    for (i = 0; i < scheme_len; ++i) {
        scheme_buffer[i] = (char)tolower((unsigned char)scheme_buffer[i]);
    }

    if (strcmp(scheme_buffer, "http") == 0) {
        default_port = 80;
    }
    else if (strcmp(scheme_buffer, "https") == 0) {
        default_port = 443;
    }
    else if (strcmp(scheme_buffer, "ftp") == 0) {
        default_port = 21;
    }
    else {
        fprintf(stderr,
                "[VALIDATION] Unsupported scheme '%s'. Allowed: http, https, ftp.\n",
                scheme_buffer);
        return FALSE;
    }

    host_begin = scheme_separator + 3;
    if (*host_begin == '\0') {
        fprintf(stderr, "[VALIDATION] Missing hostname.\n");
        return FALSE;
    }

    host_end = host_begin;
    while (*host_end != '\0' && *host_end != ':' && *host_end != '/') {
        host_end++;
    }

    hostname_len = (size_t)(host_end - host_begin);
    if (hostname_len == 0 || hostname_len >= host_out_size) {
        fprintf(stderr, "[VALIDATION] Host name missing or too long.\n");
        return FALSE;
    }

    memcpy(host_out, host_begin, hostname_len);
    host_out[hostname_len] = '\0';

    for (i = 0; i < hostname_len; ++i) {
        char c = host_out[i];
        if (!(isalnum((unsigned char)c) || c == '.' || c == '-')) {
            fprintf(stderr,
                    "[VALIDATION] Illegal character '%c' in hostname.\n", c);
            return FALSE;
        }
    }

    *port_out = default_port;

    if (*host_end == ':') {
        const char *port_begin = host_end + 1;
        const char *p = port_begin;
        long parsed_port;
        char port_buf[6];
        size_t port_len;

        if (*port_begin == '\0') {
            fprintf(stderr, "[VALIDATION] Port specified but empty.\n");
            return FALSE;
        }

        while (*p != '\0' && *p != '/') {
            if (!isdigit((unsigned char)*p)) {
                fprintf(stderr,
                        "[VALIDATION] Non-digit in port: '%c'.\n", *p);
                return FALSE;
            }
            p++;
        }

        port_len = (size_t)(p - port_begin);
        if (port_len == 0 || port_len >= sizeof(port_buf)) {
            fprintf(stderr, "[VALIDATION] Port too long.\n");
            return FALSE;
        }

        memcpy(port_buf, port_begin, port_len);
        port_buf[port_len] = '\0';

        parsed_port = strtol(port_buf, NULL, 10);
        if (parsed_port <= 0 || parsed_port > 65535) {
            fprintf(stderr, "[VALIDATION] Port value out of range (1-65535).\n");
            return FALSE;
        }

        *port_out = (int)parsed_port;
    }

    return TRUE;
}

/* -----------------------------------------
 * DNS resolution (IPv4 only)
 * ----------------------------------------- */
int resolve_dns_ipv4(const char *hostname,
                     char *ip_out,
                     size_t ip_out_size)
{
    struct addrinfo hints;
    struct addrinfo *result = NULL;
    struct sockaddr_in *ipv4_addr;
    int status;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    status = getaddrinfo(hostname, NULL, &hints, &result);
    if (status != 0 || result == NULL) {
        fprintf(stderr, "[DNS] getaddrinfo failed: %s\n",
                (status != 0) ? gai_strerror(status) : "unknown error");
        return FALSE;
    }

    ipv4_addr = (struct sockaddr_in *)result->ai_addr;

    if (!inet_ntop(AF_INET,
                   &ipv4_addr->sin_addr,
                   ip_out,
                   (socklen_t)ip_out_size))
    {
        perror("[DNS] inet_ntop");
        freeaddrinfo(result);
        return FALSE;
    }

    freeaddrinfo(result);
    return TRUE;
}

/* -----------------------------------------
 * Raw ICMP echo request (ping)
 * ----------------------------------------- */
int perform_raw_icmp_ping(const char *ip_address)
{
    int socket_fd;
    struct sockaddr_in destination;
    char send_buffer[64];
    char recv_buffer[1024];

    struct icmphdr *icmp_header_out;
    struct icmphdr *icmp_header_in;

    struct iphdr *ip_header_in;

    int sequence_number = 1;
    int process_id = getpid() & 0xFFFF;

    struct timeval timeout;
    fd_set read_fds;

    ssize_t sent_length;
    ssize_t received_length;

    socklen_t address_length;
    int select_status;

    /* Create raw ICMP socket */
    socket_fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (socket_fd < 0) {
        if (errno == EPERM || errno == EACCES) {
            fprintf(stderr,
                "[ICMP] Permission denied. Run the program as root.\n");
        } else {
            perror("[ICMP] socket");
        }
        return -1;
    }

    /* Configure recv timeout */
    timeout.tv_sec  = 2;
    timeout.tv_usec = 0;

    if (setsockopt(socket_fd,
                   SOL_SOCKET,
                   SO_RCVTIMEO,
                   &timeout,
                   sizeof(timeout)) < 0)
    {
        perror("[ICMP] setsockopt SO_RCVTIMEO");
        close(socket_fd);
        return -1;
    }

    memset(&destination, 0, sizeof(destination));
    destination.sin_family = AF_INET;

    if (inet_pton(AF_INET, ip_address, &destination.sin_addr) <= 0) {
        fprintf(stderr,
                "[ICMP] Invalid IP address: %s\n", ip_address);
        close(socket_fd);
        return -1;
    }

    /* Build ICMP Echo Request packet */
    memset(send_buffer, 0, sizeof(send_buffer));

    icmp_header_out = (struct icmphdr *)send_buffer;
    icmp_header_out->type = ICMP_ECHO;
    icmp_header_out->code = 0;
    icmp_header_out->un.echo.id       = htons((unsigned short)process_id);
    icmp_header_out->un.echo.sequence = htons((unsigned short)sequence_number);
    icmp_header_out->checksum = 0;

    icmp_header_out->checksum =
        compute_icmp_checksum((unsigned short *)icmp_header_out,
                              sizeof(struct icmphdr));

    /* Send packet */
    sent_length = sendto(socket_fd,
                         send_buffer,
                         sizeof(struct icmphdr),
                         0,
                         (struct sockaddr *)&destination,
                         sizeof(destination));

    if (sent_length < 0) {
        perror("[ICMP] sendto");
        close(socket_fd);
        return 0;
    }

    /* Wait for reply */
    FD_ZERO(&read_fds);
    FD_SET(socket_fd, &read_fds);

    timeout.tv_sec  = 2;
    timeout.tv_usec = 0;

    select_status = select(socket_fd + 1,
                           &read_fds,
                           NULL,
                           NULL,
                           &timeout);

    if (select_status <= 0) {
        if (select_status < 0) perror("[ICMP] select");
        close(socket_fd);
        return 0;
    }

    address_length = sizeof(destination);

    received_length = recvfrom(socket_fd,
                               recv_buffer,
                               sizeof(recv_buffer),
                               0,
                               (struct sockaddr *)&destination,
                               &address_length);

    if (received_length < 0) {
        perror("[ICMP] recvfrom");
        close(socket_fd);
        return 0;
    }

    /* Parse IP header */
    ip_header_in = (struct iphdr *)recv_buffer;
    int ip_header_length = ip_header_in->ihl * 4;

    if (received_length <
        ip_header_length + (int)sizeof(struct icmphdr))
    {
        fprintf(stderr, "[ICMP] Received packet too short.\n");
        close(socket_fd);
        return 0;
    }

    /* Parse ICMP header */
    icmp_header_in =
        (struct icmphdr *)(recv_buffer + ip_header_length);

    if (icmp_header_in->type == ICMP_ECHOREPLY &&
        ntohs(icmp_header_in->un.echo.id) == (unsigned short)process_id &&
        ntohs(icmp_header_in->un.echo.sequence) == (unsigned short)sequence_number)
    {
        close(socket_fd);
        return 1;
    }

    close(socket_fd);
    return 0;
}

/* -----------------------------------------
 * ICMP checksum
 * ----------------------------------------- */
unsigned short compute_icmp_checksum(unsigned short *data, int length)
{
    unsigned long sum = 0;

    while (length > 1) {
        sum += *data++;
        length -= 2;
    }

    if (length == 1) {
        unsigned short temp = 0;
        *(unsigned char *)&temp = *(unsigned char *)data;
        sum += temp;
    }

    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);

    return (unsigned short)(~sum);
}
