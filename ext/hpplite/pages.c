/* Page-based capture (#146): the page root and the page batch. See pages.h. */
#include <stdlib.h>
#include "hpplite_sqlite.h"
#include "pages.h"
#include "sha256.h"
#include <string.h>
#include <stdio.h>

/* ------------------------------------------------------------- CRC64 */
uint64_t hpplite_crc64(uint64_t crc, const unsigned char *p, size_t n) {
  static uint64_t tab[256];
  static int init;
  size_t i;
  if (!init) {
    int k;
    for (i = 0; i < 256; i++) { uint64_t c = i; for (k = 0; k < 8; k++) c = (c & 1) ? (c >> 1) ^ 0xC96C5795D7870F42ull : c >> 1; tab[i] = c; }
    init = 1;
  }
  crc = ~crc;
  for (i = 0; i < n; i++) crc = tab[(crc ^ p[i]) & 0xff] ^ (crc >> 8);
  return ~crc;
}

/* ---------------------------------------------------------- the root */
struct HpplitePageRoot {
  int pageSize;
  unsigned nPages;                 /* the file's length in pages */
  unsigned cap;                    /* leaves allocated, a power of two >= nPages */
  unsigned char *aNode;            /* 2*cap nodes of 32 bytes: node i's children are 2i and 2i+1, leaves from cap */
  uint64_t *aCrc;                  /* per page, for the rolling checksum */
  uint64_t crc;
};
#define NODE(pr, i) ((pr)->aNode + (size_t)(i) * 32)

/* Page 1's file format bytes (18-19: 1 in rollback-journal mode, 2 in WAL) and
** its change counters (24-27, 92-95: moved by a rollback-mode replica so its
** readers notice) are not content: a WAL-mode sequencer and a rollback-mode
** replica hash to one root. */
static void leafHash(unsigned pgno, const unsigned char *page, int pageSize, unsigned char out[32]) {
  unsigned char tag[8] = { 'H', 'P', 'P', '4', (unsigned char)(pgno >> 24), (unsigned char)(pgno >> 16), (unsigned char)(pgno >> 8), (unsigned char)pgno };
  if (pgno == 1 && pageSize >= 100) {
    unsigned char *masked = sqlite3_malloc64((sqlite3_uint64)pageSize);
    if (masked) {
      memcpy(masked, page, (size_t)pageSize);
      masked[18] = masked[19] = 0; memset(masked + 24, 0, 4); memset(masked + 92, 0, 4);
      hpplite_sha256_prefixed(tag, 8, masked, (size_t)pageSize, out);
      sqlite3_free(masked);
      return;
    }
  }
  hpplite_sha256_prefixed(tag, 8, page, (size_t)pageSize, out);
}
static void innerHash(const unsigned char *l, const unsigned char *r, unsigned char out[32]) {
  hpplite_sha256_prefixed(l, 32, r, 32, out);
}
static void pathUp(HpplitePageRoot *pr, unsigned leaf) {
  unsigned i = pr->cap + leaf;
  while (i > 1) { i >>= 1; innerHash(NODE(pr, 2 * i), NODE(pr, 2 * i + 1), NODE(pr, i)); }
}

HpplitePageRoot *hpplite_pageroot_new(int pageSize) {
  HpplitePageRoot *pr = sqlite3_malloc64(sizeof(*pr));
  if (!pr) return NULL;
  memset(pr, 0, sizeof(*pr));
  pr->pageSize = pageSize;
  return pr;
}
void hpplite_pageroot_free(HpplitePageRoot *pr) {
  if (!pr) return;
  sqlite3_free(pr->aNode); sqlite3_free(pr->aCrc); sqlite3_free(pr);
}

/* room for n leaves: a bigger tree is rebuilt from the leaves (rare: the file doubled) */
static int grow(HpplitePageRoot *pr, unsigned n) {
  unsigned cap = pr->cap ? pr->cap : 16, i;
  unsigned char *aNew; uint64_t *aCrc;
  while (cap < n) cap *= 2;
  if (cap == pr->cap) return SQLITE_OK;
  aNew = sqlite3_malloc64((sqlite3_uint64)cap * 2 * 32);
  aCrc = NULL;
  if (!aNew) return SQLITE_NOMEM;
  memset(aNew, 0, (size_t)cap * 2 * 32);
  if (pr->aNode) memcpy(aNew + (size_t)cap * 32, pr->aNode + (size_t)pr->cap * 32, (size_t)pr->cap * 32);
  sqlite3_free(pr->aNode);
  pr->aNode = aNew; pr->aCrc = aCrc; pr->cap = cap;
  for (i = cap - 1; i >= 1; i--) innerHash(NODE(pr, 2 * i), NODE(pr, 2 * i + 1), NODE(pr, i));
  return SQLITE_OK;
}

int hpplite_pageroot_set(HpplitePageRoot *pr, unsigned pgno, const unsigned char *page) {
  if (!pr || pgno == 0) return SQLITE_MISUSE;
  if (pgno > pr->cap && grow(pr, pgno) != SQLITE_OK) return SQLITE_NOMEM;
  leafHash(pgno, page, pr->pageSize, NODE(pr, pr->cap + pgno - 1));
  pathUp(pr, pgno - 1);
  if (pgno > pr->nPages) pr->nPages = pgno;
  return SQLITE_OK;
}

int hpplite_pageroot_truncate(HpplitePageRoot *pr, unsigned nPages) {
  unsigned i;
  if (!pr) return SQLITE_MISUSE;
  if (nPages > pr->cap && grow(pr, nPages) != SQLITE_OK) return SQLITE_NOMEM;
  for (i = nPages; i < pr->nPages; i++) {           /* pages beyond the end: absent */
    memset(NODE(pr, pr->cap + i), 0, 32);
    pathUp(pr, i);
  }
  pr->nPages = nPages;
  return SQLITE_OK;
}
unsigned hpplite_pageroot_pages(const HpplitePageRoot *pr) { return pr ? pr->nPages : 0; }
const unsigned char *hpplite_pageroot_leaves(const HpplitePageRoot *pr) { return pr && pr->aNode && pr->nPages ? NODE(pr, pr->cap) : NULL; }
uint64_t hpplite_pageroot_crc(const HpplitePageRoot *pr) { (void)pr; return 0; }   /* no rolling checksum: the root is the integrity (#146) */

void hpplite_pageroot_get(const HpplitePageRoot *pr, unsigned char out[32]) {
  SHA256_CTX c;
  unsigned char hdr[12];
  unsigned ps = pr ? (unsigned)pr->pageSize : 0, n = pr ? pr->nPages : 0;
  hdr[0] = 'H'; hdr[1] = 'P'; hdr[2] = 'R'; hdr[3] = '4';
  hdr[4] = (unsigned char)(ps >> 24); hdr[5] = (unsigned char)(ps >> 16); hdr[6] = (unsigned char)(ps >> 8); hdr[7] = (unsigned char)ps;
  hdr[8] = (unsigned char)(n >> 24); hdr[9] = (unsigned char)(n >> 16); hdr[10] = (unsigned char)(n >> 8); hdr[11] = (unsigned char)n;
  hpplite_sha256_init(&c);
  hpplite_sha256_update(&c, hdr, 12);
  if (pr && pr->aNode && pr->cap) {
    /* the Merkle root over the smallest power of two of leaves that holds the
    ** pages, whatever the tree's capacity: the leftmost subtree of that size
    ** (a tree that grew and was truncated gives the root a fresh one gives) */
    unsigned need = 1, idx;
    while (need < n) need *= 2;
    idx = pr->cap / need;                            /* both powers of two: the subtree's node index */
    hpplite_sha256_update(&c, NODE(pr, idx), 32);
  }
  hpplite_sha256_final(&c, out);
}

struct HppliteDbFile { sqlite3_file *f; char *zName; };
HppliteDbFile *hpplite_dbfile_open(const char *zPath) {
  sqlite3_vfs *vfs = sqlite3_vfs_find(NULL);
  HppliteDbFile *d;
  int outFlags = 0;
  if (!vfs || !zPath) return NULL;
  d = sqlite3_malloc64(sizeof(*d));
  if (!d) return NULL;
  d->f = sqlite3_malloc64((sqlite3_uint64)vfs->szOsFile);
  d->zName = sqlite3_mprintf("%s", zPath);                /* the VFS keeps the name for the file's life */
  if (!d->f || !d->zName) { sqlite3_free(d->f); sqlite3_free(d->zName); sqlite3_free(d); return NULL; }
  memset(d->f, 0, (size_t)vfs->szOsFile);
  if (vfs->xOpen(vfs, d->zName, d->f, SQLITE_OPEN_READONLY | SQLITE_OPEN_MAIN_DB, &outFlags) != SQLITE_OK) {
    if (d->f->pMethods) d->f->pMethods->xClose(d->f);
    sqlite3_free(d->f); sqlite3_free(d->zName); sqlite3_free(d);
    return NULL;
  }
  return d;
}
size_t hpplite_dbfile_read(HppliteDbFile *d, void *buf, size_t n, int64_t off) {
  sqlite3_int64 size = 0;
  if (!d || d->f->pMethods->xFileSize(d->f, &size) != SQLITE_OK || off >= size) return 0;
  if ((sqlite3_int64)n > size - off) n = (size_t)(size - off);
  return d->f->pMethods->xRead(d->f, buf, (int)n, off) == SQLITE_OK ? n : 0;
}
void hpplite_dbfile_close(HppliteDbFile *d) {
  if (!d) return;
  d->f->pMethods->xClose(d->f);
  sqlite3_free(d->f); sqlite3_free(d->zName); sqlite3_free(d);
}

/* SQLite's lock-byte page (#363): the page holding the pending byte, 0x40000000 unless a test moved it. SQLite never
** writes it, so it is in no commit: never a leaf, never in an image, never read from the file. 0 for no page size */
unsigned hpplite_lock_page(int pageSize) {
  unsigned pending = (unsigned)sqlite3_test_control(SQLITE_TESTCTRL_PENDING_BYTE, 0);
  if (pending == 0) pending = 0x40000000u;          /* a build without test controls */
  return pageSize > 0 ? pending / (unsigned)pageSize + 1 : 0;
}

HpplitePageRoot *hpplite_pageroot_from_file(const char *zPath, int *pPageSize) {
  HppliteDbFile *f = hpplite_dbfile_open(zPath);
  unsigned char hdr[100], *page;
  int pageSize;
  unsigned n, i;
  HpplitePageRoot *pr;
  if (!f) return NULL;
  if (hpplite_dbfile_read(f, hdr, 100, 0) != 100) { hpplite_dbfile_close(f); return NULL; }
  pageSize = (hdr[16] << 8) | hdr[17];
  if (pageSize == 1) pageSize = 65536;
  n = ((unsigned)hdr[28] << 24) | ((unsigned)hdr[29] << 16) | ((unsigned)hdr[30] << 8) | hdr[31];   /* the header's page count */
  pr = hpplite_pageroot_new(pageSize);
  page = sqlite3_malloc64((sqlite3_uint64)pageSize);
  if (!pr || !page || grow(pr, n ? n : 1) != SQLITE_OK) { hpplite_pageroot_free(pr); sqlite3_free(page); hpplite_dbfile_close(f); return NULL; }
  for (i = 1; i <= n; i++) {
    if (i == hpplite_lock_page(pageSize)) continue;
    if (hpplite_dbfile_read(f, page, (size_t)pageSize, (int64_t)(i - 1) * pageSize) != (size_t)pageSize) break;
    hpplite_pageroot_set(pr, i, page);
  }
  hpplite_dbfile_close(f);
  sqlite3_free(page);
  if (pPageSize) *pPageSize = pageSize;
  return pr;
}

/* --------------------------------------------------------- the batch */
#define PB_MAGIC "HPPL"
#define PB_VERSION 2u
#define PB_HEADER_V1 56u                               /* magic 4, version 4, pageSize 4, commitSize 4, first 8, last 8, salt1 4, salt2 4, time 8, nPages 4, nName 4 (the name follows the trailer, #160) */
#define PB_HEADER 64u                                  /* v2: ...piece 4, flags 4 (bit 0: more pieces follow) (#152) */
#define PB_TRAILER 40u                                 /* root 32, crc 8 */

static void w32(unsigned char *p, unsigned v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }
static void w64(unsigned char *p, uint64_t v) { w32(p, (unsigned)(v >> 32)); w32(p + 4, (unsigned)v); }
static unsigned r32(const unsigned char *p) { return ((unsigned)p[0] << 24) | ((unsigned)p[1] << 16) | ((unsigned)p[2] << 8) | p[3]; }
static uint64_t r64(const unsigned char *p) { return ((uint64_t)r32(p) << 32) | r32(p + 4); }

int hpplite_pagebatch_is(const unsigned char *p, size_t n) {
  return p && n >= PB_HEADER_V1 && memcmp(p, PB_MAGIC, 4) == 0 && (r32(p + 4) == 1u || r32(p + 4) == PB_VERSION);
}

static size_t pagebatch_len(const HpplitePageBatch *b) {
  unsigned nName = b->zName ? b->nName : 0;
  return PB_HEADER + (6 + (size_t)b->pageSize) * b->nPages + PB_TRAILER + nName;
}

size_t hpplite_pagebatch_head(const HpplitePageBatch *b, unsigned char *p) {
  unsigned nName = b->zName ? b->nName : 0;
  memcpy(p, PB_MAGIC, 4); w32(p + 4, PB_VERSION); w32(p + 8, b->pageSize); w32(p + 12, b->commitSize);
  w64(p + 16, b->firstCommit); w64(p + 24, b->lastCommit); w32(p + 32, b->salt1); w32(p + 36, b->salt2);
  w64(p + 40, b->timestampMs); w32(p + 48, b->nPages); w32(p + 52, nName);
  w32(p + 56, b->piece); w32(p + 60, b->bMore ? 1u : 0u);
  return PB_HEADER;
}
size_t hpplite_pagebatch_tail(const HpplitePageBatch *b, unsigned char *p) {
  unsigned nName = b->zName ? b->nName : 0;
  memcpy(p, b->root, 32); w64(p + 32, b->crc);
  if (nName) memcpy(p + PB_TRAILER, b->zName, nName);
  return PB_TRAILER + nName;
}
size_t hpplite_pagebatch_rec(unsigned pgno, unsigned flags, unsigned char *p) {
  w32(p, pgno); p[4] = (unsigned char)(flags >> 8); p[5] = (unsigned char)flags;
  return 6;
}
size_t hpplite_pagebatch_size(const HpplitePageBatch *b) { return pagebatch_len(b); }

/* the batch's bytes into p, pagebatch_len(b) of them */
static void pagebatch_write(const HpplitePageBatch *b, unsigned char *p) {
  size_t rec = 6 + (size_t)b->pageSize, o = PB_HEADER;
  unsigned i;
  hpplite_pagebatch_head(b, p);
  for (i = 0; i < b->nPages; i++) {
    w32(p + o, b->aPage[i].pgno); p[o + 4] = (unsigned char)(b->aPage[i].flags >> 8); p[o + 5] = (unsigned char)b->aPage[i].flags;
    if (b->aPage[i].body) memcpy(p + o + 6, b->aPage[i].body, (size_t)b->pageSize);     /* NULL: the caller fills it */
    o += rec;
  }
  hpplite_pagebatch_tail(b, p + o);
}

/* where record i's body lies in an encoded batch of this page size */
size_t hpplite_pagebatch_body_at(unsigned i, unsigned pageSize) { return PB_HEADER + (size_t)i * (6 + (size_t)pageSize) + 6; }

unsigned char *hpplite_pagebatch_encode(const HpplitePageBatch *b, size_t *pLen) {
  size_t len = pagebatch_len(b);
  unsigned char *p = sqlite3_malloc64(len);
  if (!p) return NULL;
  pagebatch_write(b, p);
  *pLen = len;
  return p;
}

int hpplite_pagebatch_meta(const unsigned char *p, size_t n, uint64_t *pTimestampMs, int *pMore) {
  if (!hpplite_pagebatch_is(p, n) || n < 64) return -1;
  if (pTimestampMs) *pTimestampMs = r64(p + 40);
  if (pMore) *pMore = r32(p + 4) == 1u ? 0 : (int)(r32(p + 60) & 1u);
  return 0;
}

HpplitePageBatch *hpplite_pagebatch_decode(const unsigned char *p, size_t n) {
  HpplitePageBatch *b;
  size_t rec, o;
  unsigned i, hdr;
  if (!hpplite_pagebatch_is(p, n)) return NULL;
  hdr = r32(p + 4) == 1u ? PB_HEADER_V1 : PB_HEADER;
  if (n < hdr) return NULL;                            /* a v2 header is 64 bytes: is() checks only v1's 56 (#343) */
  o = hdr;
  b = sqlite3_malloc64(sizeof(*b));
  if (!b) return NULL;
  memset(b, 0, sizeof(*b));
  b->pageSize = r32(p + 8); b->commitSize = r32(p + 12); b->firstCommit = r64(p + 16); b->lastCommit = r64(p + 24);
  b->salt1 = r32(p + 32); b->salt2 = r32(p + 36); b->timestampMs = r64(p + 40); b->nPages = r32(p + 48); b->nName = r32(p + 52);
  if (b->pageSize < 512 || b->pageSize > 65536 || (b->pageSize & (b->pageSize - 1)) || b->nName > 255) { sqlite3_free(b); return NULL; }
  rec = 6 + (size_t)b->pageSize;
  if (hdr == PB_HEADER) { b->piece = r32(p + 56); b->bMore = r32(p + 60) & 1u; }
  if (b->nPages > n / rec || n != hdr + rec * b->nPages + PB_TRAILER + b->nName) { sqlite3_free(b); return NULL; }   /* no wrap on a 32-bit size_t */
  b->aPage = sqlite3_malloc64((sqlite3_uint64)(b->nPages ? b->nPages : 1) * sizeof(HpplitePageRec));
  if (!b->aPage) { sqlite3_free(b); return NULL; }
  for (i = 0; i < b->nPages; i++) {
    b->aPage[i].pgno = r32(p + o); b->aPage[i].flags = ((unsigned)p[o + 4] << 8) | p[o + 5]; b->aPage[i].body = p + o + 6;
    if (b->aPage[i].pgno == 0 || (i && b->aPage[i].pgno <= b->aPage[i - 1].pgno)) { hpplite_pagebatch_free(b); return NULL; }
    o += rec;
  }
  memcpy(b->root, p + o, 32); b->crc = r64(p + o + 32);
  b->zName = b->nName ? (const char *)(p + o + PB_TRAILER) : NULL;
  return b;
}

HpplitePageBatch *hpplite_pagebatch_decode_ends(const unsigned char *head, size_t nHead, const unsigned char *tail, size_t nTail,
                                                uint64_t len, size_t *pRecOff) {
  HpplitePageBatch *b;
  unsigned hdr;
  size_t rec, nEnd;
  if (!hpplite_pagebatch_is(head, nHead)) return NULL;
  hdr = r32(head + 4) == 1u ? PB_HEADER_V1 : PB_HEADER;
  if (nHead < hdr) return NULL;
  b = sqlite3_malloc64(sizeof(*b));
  if (!b) return NULL;
  memset(b, 0, sizeof(*b));
  b->pageSize = r32(head + 8); b->commitSize = r32(head + 12); b->firstCommit = r64(head + 16); b->lastCommit = r64(head + 24);
  b->salt1 = r32(head + 32); b->salt2 = r32(head + 36); b->timestampMs = r64(head + 40); b->nPages = r32(head + 48); b->nName = r32(head + 52);
  if (hdr == PB_HEADER) { b->piece = r32(head + 56); b->bMore = r32(head + 60) & 1u; }
  if (b->pageSize < 512 || b->pageSize > 65536 || (b->pageSize & (b->pageSize - 1)) || b->nName > 255) { sqlite3_free(b); return NULL; }
  rec = 6 + (size_t)b->pageSize;
  nEnd = PB_TRAILER + b->nName;
  if (len != (uint64_t)hdr + (uint64_t)rec * b->nPages + nEnd || nTail < nEnd) { sqlite3_free(b); return NULL; }
  memcpy(b->root, tail + nTail - nEnd, 32); b->crc = r64(tail + nTail - nEnd + 32);
  b->zName = b->nName ? (const char *)(tail + nTail - nEnd + PB_TRAILER) : NULL;
  *pRecOff = hdr;
  return b;
}

void hpplite_pagebatch_free(HpplitePageBatch *b) {
  if (!b) return;
  sqlite3_free(b->aPage); sqlite3_free(b);
}
