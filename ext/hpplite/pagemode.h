/*
** Page mode (#146): what a sequencer keeps between the VFS's commits and the
** batches it posts. The sink queues each commit's pages; a build takes queued
** commits into a page batch (the dirty set as diffs against the images the
** last finalized batch left, the root after); a finalize or a failure settles
** it. One thread builds and settles; the sink is the application's thread.
*/
#ifndef HPPLITE_PAGEMODE_H
#define HPPLITE_PAGEMODE_H
#include <stdint.h>
#include <stddef.h>

typedef struct HpplitePageMode HpplitePageMode;
/* Start on a database file: its pages are read once (the root, the images
** diffs are taken against) and its commits are watched from here on. The
** caller has checkpointed it, so the file holds everything. */
HpplitePageMode *hpplite_pagemode_start(const char *zPath, int bWatch, unsigned startFrame);   /* bWatch 0: a replica, applying what it is sent; startFrame: WAL frames the file holds already */
void hpplite_pagemode_stop(HpplitePageMode *pm);
/* a sequencer-to-be applying the chain's pages: its own watch off meanwhile (what the
** apply and the journal-mode switches write is not a commit of its own), on again after */
void hpplite_pagemode_pause(HpplitePageMode *pm);
void hpplite_pagemode_resume(HpplitePageMode *pm);
/* The file as it is, whole, as the next batch (every page full): a new rollup's
** first batch, or a sequencer back on a file the chain does not have all of */
int hpplite_pagemode_snapshot(HpplitePageMode *pm);
/* The same while the node runs: the page images read again from the file (its
** state differs from the one this page mode holds, a divergence the WAL never
** showed), then the file whole as the next batch. Nothing may be pending */
int hpplite_pagemode_resync(HpplitePageMode *pm);
/* commits waiting to be posted (queued, or in the batch being settled) */
unsigned hpplite_pagemode_pending(HpplitePageMode *pm);
uint64_t hpplite_pagemode_captured(HpplitePageMode *pm);   /* commits the sink saw since the start (the file as opened not among them) */
void hpplite_pagemode_discard(HpplitePageMode *pm);
void hpplite_pagemode_set_name(HpplitePageMode *pm, const char *zName);   /* the database's name on the next batch built (batch 1), NULL for none (#160) */        /* the queue dropped: the file is about to be rebuilt from the chain */
size_t hpplite_pagemode_pending_bytes(HpplitePageMode *pm);
/* Take queued commits into a batch of at most maxBytes of page records (at
** least one commit). *ppBytes (sqlite3_free) are the batch's bytes, root the
** root after it; *pMore says more commits wait. SQLITE_DONE: nothing queued. */
int hpplite_pagemode_build(HpplitePageMode *pm, size_t maxBytes, unsigned char **ppBytes, size_t *pLen, unsigned char root[32], int *pMore);
/* the same with exactly nCommits taken (adopting a batch found on the chain) */
int hpplite_pagemode_build_n(HpplitePageMode *pm, unsigned nCommits, unsigned maxRecords, unsigned char **ppBytes, size_t *pLen, unsigned char root[32], int *pMore);   /* exactly these commits; maxRecords: the piece of one commit this many records long (0: whole) */
int hpplite_pagemode_piece_open(HpplitePageMode *pm);
int hpplite_pagemode_piece_more(HpplitePageMode *pm);   /* the batch just built is a piece with more after it */   /* a commit cut over batches has pieces still to post (#152) */
/* a replica: the pages a batch applied, into the root */
int hpplite_pagemode_applied(HpplitePageMode *pm, unsigned pgno, const unsigned char *page);
int hpplite_pagemode_applied_size(HpplitePageMode *pm, unsigned nPages);
/* a replica copied over from another file it was rebuilt in (#166): that one's page tree taken */
int hpplite_pagemode_take_root(HpplitePageMode *pm, HpplitePageMode *from);
/* the built batch is finalized: its images are now the base for the next */
void hpplite_pagemode_finalized(HpplitePageMode *pm);
/* the built batch was not finalized: the root goes back, its commits return to the queue */
void hpplite_pagemode_failed(HpplitePageMode *pm);
/* The database as of the last finalized batch, from the images kept for the
** diffs (no read of the live file): a page batch with every page full, its
** root that batch's. A snapshot (#221). SQLITE_BUSY: a whole file is queued and
** not yet finalized; the flush thread's, between batches. */
int hpplite_pagemode_image(HpplitePageMode *pm, unsigned char **ppBytes, size_t *pLen, unsigned char root[32]);
/* The image streamed (#364: never whole in memory): _begin says its length and root (SQLITE_BUSY: a whole file still
** queued); _stream hands its bytes to xOut in order - the header, every page from the posted file a few at a time,
** the trailer (nonzero from xOut: SQLITE_ABORT). The same bytes as hpplite_pagemode_image's.
** With the nBase page hashes of an earlier state (#450): only the pages that differ from it, each whole; *pnPages says
** how many. aBase NULL: every page */
int hpplite_pagemode_image_begin(HpplitePageMode *pm, const unsigned char *aBase, unsigned nBase, uint64_t *pLen, unsigned *pnPages, unsigned char root[32]);
int hpplite_pagemode_image_stream(HpplitePageMode *pm, const unsigned char *aBase, unsigned nBase, int (*xOut)(void *, const unsigned char *, size_t), void *pArg);
/* the page hashes of the last finalized batch's state, 32 bytes each (the page mode's own: until the next batch) */
const unsigned char *hpplite_pagemode_leaves(HpplitePageMode *pm, unsigned *pn);
/* the root after the last finalized batch */
void hpplite_pagemode_root(HpplitePageMode *pm, unsigned char out[32]);
int hpplite_pagemode_page_size(HpplitePageMode *pm);

#endif
