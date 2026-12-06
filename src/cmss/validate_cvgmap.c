#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>

#include "cmss_config.h"

static int read_cvgmap_exact(const char *fname, uint8_t cvgmap[CVG_MAP_SIZE]) {
  struct stat st;
  if (stat(fname, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != CVG_MAP_SIZE) {
    fprintf(stderr, "validate_cvgmap: invalid or missing coverage map '%s'\n", fname);
    return -1;
  }
  FILE *fp = fopen(fname, "rb");
  if (!fp) {
    perror(fname);
    return -1;
  }
  size_t n = fread(cvgmap, 1, CVG_MAP_SIZE, fp);
  fclose(fp);
  if (n != CVG_MAP_SIZE) {
    fprintf(stderr, "validate_cvgmap: short read on '%s' (%zu/%d)\n", fname, n, CVG_MAP_SIZE);
    return -1;
  }
  return 0;
}

static int validate_global_cvgmap(const char *path) {
  uint8_t cvgmap[CVG_MAP_SIZE];
  if (read_cvgmap_exact(path, cvgmap) != 0) return 1;
  unsigned covered_edges = 0;
  unsigned covered_bits = 0;
  for (int i = 0; i < CVG_MAP_SIZE; ++i) {
    uint8_t hit = (uint8_t)(~cvgmap[i]);
    if (hit) {
      ++covered_edges;
      covered_bits += (unsigned)__builtin_popcount((unsigned)hit);
    }
  }
  printf("cvg_map=%s size=%d covered_edges=%u covered_bits=%u density=%.2f%%\n",
         path, CVG_MAP_SIZE, covered_edges, covered_bits,
         (100.0 * covered_edges) / (double)CVG_MAP_SIZE);
  return 0;
}

static int cvgmap_dump_readable(const char *input) {
  uint8_t cvgmap[CVG_MAP_SIZE];
  if (read_cvgmap_exact(input, cvgmap) != 0) return 1;
  FILE *fp = fopen("tmp", "w");
  if (!fp) {
    perror("tmp");
    return 1;
  }
  for (int i = 0; i < CVG_MAP_SIZE; ++i) {
    fprintf(fp, "%d: val: 0x%02X\n", i, cvgmap[i]);
  }
  fclose(fp);
  return 0;
}

int main(int argc, char **argv) {
  int opt;
  int do_validate = 0;
  const char *map_path = "cvg_map";
  const char *dump_path = NULL;

  while ((opt = getopt(argc, argv, "+c:s:d:")) > 0) {
    switch (opt) {
      case 'c':
        map_path = optarg;
        do_validate = 1;
        break;
      case 's':
        /* Legacy -s <count> flag now validates the single authoritative root cvg_map. */
        do_validate = 1;
        break;
      case 'd':
        dump_path = optarg;
        break;
      default:
        fprintf(stderr, "Usage: validate_cvgmap [-c <cvg_map_path>] [-d <cvg_map_path>]\n");
        return 2;
    }
  }
  if (optind < argc) {
    fprintf(stderr, "validate_cvgmap: unexpected argument '%s'\n", argv[optind]);
    return 2;
  }
  if (!do_validate && !dump_path) do_validate = 1;
  int rc = 0;
  if (do_validate) rc |= validate_global_cvgmap(map_path);
  if (dump_path) rc |= cvgmap_dump_readable(dump_path);
  return rc ? 1 : 0;
}
