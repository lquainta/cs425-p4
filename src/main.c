#include "lab.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef TEST
#define main main_exclude
#endif

static void usage(FILE *out)
{
  fprintf(out, "Usage: myapp [-s] <capture>\n"
               "\n"
               "  -s         print only the flow summary\n"
               "  <capture>  a pcap file of Ethernet frames\n");
}

/* Read the whole file into memory. Returns false and sets errno on failure. */
static bool read_file(const char *path, uint8_t **buf, size_t *len)
{
  FILE *f = fopen(path, "rb");
  if (f == NULL)
  {
    return false;
  }
  size_t cap = 1 << 16;
  size_t n = 0;
  uint8_t *data = malloc(cap);
  if (data == NULL)
  {
    fclose(f);
    return false;
  }
  for (;;)
  {
    if (n == cap)
    {
      uint8_t *grown = realloc(data, cap * 2);
      if (grown == NULL)
      {
        free(data);
        fclose(f);
        errno = ENOMEM;
        return false;
      }
      data = grown;
      cap *= 2;
    }
    size_t got = fread(data + n, 1, cap - n, f);
    n += got;
    if (got == 0)
    {
      break;
    }
  }
  int bad = ferror(f);
  int saved = errno;
  fclose(f);
  if (bad)
  {
    free(data);
    errno = saved ? saved : EIO;
    return false;
  }
  *buf = data;
  *len = n;
  return true;
}

int main(int argc, char *argv[])
{
  if (argc == 1)
  {
    usage(stdout);
    return 0;
  }

  bool summary_only = false;
  int opt;
  while ((opt = getopt(argc, argv, "s")) != -1)
  {
    if (opt == 's')
    {
      summary_only = true;
    }
    else
    {
      usage(stderr);
      return 1;
    }
  }
  if (optind != argc - 1)
  {
    usage(stderr);
    return 1;
  }

  const char *path = argv[optind];
  uint8_t *buf = NULL;
  size_t len = 0;
  if (!read_file(path, &buf, &len))
  {
    fprintf(stderr, "myapp: %s: %s\n", path, strerror(errno));
    return 2;
  }
  int status = report_capture(buf, len, path, summary_only, stdout, stderr);
  free(buf);
  return status;
}
