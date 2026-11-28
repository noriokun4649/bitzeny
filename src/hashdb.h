#ifndef BITCOIN_HASHDB_H
#define BITCOIN_HASHDB_H

#include "dbwrapper.h"
#include "primitives/block.h"
#include "uint256.h"

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

//! max. -dbcache share for the hash database (MiB)
static const int64_t nMaxHashDBCache = 256;

/**
 * Computes the yescrypt PoW hashes of block headers on a fixed set of threads.
 *
 * The threads live as long as the pool on purpose: yescrypt keeps its scratch
 * memory in thread-local storage, so short-lived threads would leak it.
 */
class CHeaderHashWorkerPool
{
public:
    CHeaderHashWorkerPool();
    ~CHeaderHashWorkerPool();

    /** Hash all headers. The calling thread takes part in the work. */
    std::vector<uint256> HashAll(const std::vector<const CBlockHeader*>& headers);

private:
    void WorkerLoop();
    void HashUntilJobDone();

    std::vector<std::thread> m_threads;
    std::mutex m_one_job_at_a_time;

    std::mutex m_mutex;
    std::condition_variable m_job_posted;
    std::condition_variable m_job_finished;
    uint64_t m_job_id = 0;
    size_t m_busy_workers = 0;
    bool m_shutdown = false;

    // The job being processed. Only valid while HashAll() is running.
    const std::vector<const CBlockHeader*>* m_job_headers = nullptr;
    std::vector<uint256>* m_job_hashes = nullptr;
    std::atomic<size_t> m_next_index{0};
};

/** Access to the hash database (hashes/) */
class CHashDB : public CDBWrapper
{
public:
    CHashDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);

    /** PoW hash of one header. On a cache miss it is computed and stored. */
    uint256 GetHash(const CBlockHeader& block);

    /**
     * PoW hashes of many headers. Cache misses are computed in parallel and
     * stored with a single batch write.
     */
    std::vector<uint256> GetHashes(const std::vector<CBlockHeader>& headers);

private:
    struct CheapHasher {
        size_t operator()(const uint256& h) const { return h.GetCheapHash(); }
    };

    bool LookupHash(const CBlockHeader& block, const uint256& header_id, uint256& hash);
    void RememberHash(const uint256& header_id, const uint256& hash);

    CHeaderHashWorkerPool m_worker_pool;

    //! Recently used PoW hashes, keyed by SHA256d of the header. Headers are
    //! looked up again right after they are hashed (e.g. in AcceptBlockHeader),
    //! and this saves reading them back from LevelDB.
    std::mutex m_recent_mutex;
    std::unordered_map<uint256, uint256, CheapHasher> m_recent_hashes;
};

extern CHashDB *phashdb;

#endif //BITCOIN_HASHDB_H
