#include "detector.h"
#include <math.h>
#include "detector.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
/* TODO: implement the three functions described in detector.h.
 * Hints: count byte frequencies in a size_t[256] table,
 *        H = -sum(p * log2(p)) over bytes with p > 0,
 *        use lstat()/O_NOFOLLOW so symlinks are never followed. */



double shannon_entropy(const uint8_t *buf, size_t len)
{
    // Step 1: Check invalid input
    if (buf == NULL || len == 0)
        return 0.0;

    // Step 2: Count frequency of each byte
    size_t frequency[256] = {0};

    for (size_t i = 0; i < len; i++)
    {
        frequency[buf[i]]++;
    }

    // Step 3: Calculate Shannon Entropy
    double entropy = 0.0;

    for (int i = 0; i < 256; i++)
    {
        if (frequency[i] > 0)
        {
            double probability =
                (double)frequency[i] / (double)len;

            entropy -= probability * log2(probability);
        }
    }

    // Step 4: Return the result
    return entropy;
}


int looks_encrypted(const char *path, double threshold)
{
    // Step 1: Validate input
    if (path == NULL || threshold < 0.0 || threshold > 8.0)
        return -1;

    // Step 2: Check the file without following symlinks
    struct stat st;

    if (lstat(path, &st) != 0)
        return -1;

    if (!S_ISREG(st.st_mode))
        return -1;

    // Step 3: Open the file safely
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);

    if (fd < 0)
        return -1;

    // Step 4: Verify the opened file
    struct stat opened;

    if (fstat(fd, &opened) != 0 || !S_ISREG(opened.st_mode))
    {
        close(fd);
        return -1;
    }

    // Step 5: Allocate memory for 1 MiB
    size_t max_size = 1024 * 1024;
    uint8_t *buffer = malloc(max_size);

    if (buffer == NULL)
    {
        close(fd);
        return -1;
    }

    // Step 6: Read the file
    size_t total = 0;

    while (total < max_size)
    {
        ssize_t n = read(fd, buffer + total, max_size - total);

        if (n < 0)
        {
            free(buffer);
            close(fd);
            return -1;
        }

        if (n == 0)
            break;

        total += (size_t)n;
    }

    close(fd);

    // Step 7: Handle empty files
    if (total == 0)
    {
        free(buffer);
        return 0;
    }

    // Step 8: Calculate entropy using Function 1
    double entropy = shannon_entropy(buffer, total);

    free(buffer);

    // Step 9: Compare with threshold
    return entropy >= threshold ? 1 : 0;
}



size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    // Step 1: Validate input
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    // Step 2: Open directory
    DIR *directory = opendir(dir);

    if (directory == NULL)
        return 0;

    size_t count = 0;
    struct dirent *entry;

    // Step 3: Read directory entries
    while (count < max && (entry = readdir(directory)) != NULL)
    {
        // Ignore current and parent directory
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        // Step 4: Construct full file path
        size_t dir_len = strlen(dir);
        size_t name_len = strlen(entry->d_name);

        int has_slash = (dir_len > 0 && dir[dir_len - 1] == '/');

        size_t path_len = dir_len + has_slash * 0
                        + (has_slash ? 0 : 1)
                        + name_len + 1;

        char *path = malloc(path_len);

        if (path == NULL)
            break;

        snprintf(path, path_len, "%s%s%s",
                 dir, has_slash ? "" : "/", entry->d_name);

        // Step 5: Check file type without following symlinks
        struct stat st;

        if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        {
            free(path);
            continue;
        }

        // Step 6: Analyze file entropy
        if (looks_encrypted(path, threshold) == 1)
        {
            flagged[count] = path;
            count++;
        }
        else
        {
            free(path);
        }
    }

    // Step 7: Close directory
    closedir(directory);

    // Step 8: Return number of flagged files
    return count;
}
