#include "hashdb.h"

#include "hash.h"

#include <algorithm>

CHashDB *phashdb = nullptr;

namespace {
/** Upper bound on the number of hashing worker threads. */
const unsigned int MAX_HASH_WORKERS = 31;
/** Jobs smaller than this are hashed on the calling thread only. */
const size_t MIN_HEADERS_FOR_WORKERS = 8;
/** Size limit of the recent hash cache (about 100 bytes per entry). */
const size_t MAX_RECENT_HASHES = 200000;

/** Cheap identifier of a header, used as the key of the recent hash cache. */
uint256 HeaderId(const CBlockHeader& block)
{
    return SerializeHash(block); // SHA256d of the 80-byte header
}
} // namespace

CHeaderHashWorkerPool::CHeaderHashWorkerPool()
{
    // The calling thread of HashAll() also hashes, so start one thread fewer
    // than the number of hardware threads.
    const unsigned int hardware_threads = std::thread::hardware_concurrency();
    const unsigned int worker_count = hardware_threads > 1 ? std::min(hardware_threads - 1, MAX_HASH_WORKERS) : 0;
    for (unsigned int i = 0; i < worker_count; ++i) {
        m_threads.emplace_back(&CHeaderHashWorkerPool::WorkerLoop, this);
    }
}

CHeaderHashWorkerPool::~CHeaderHashWorkerPool()
{
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_shutdown = true;
    }
    m_job_posted.notify_all();
    for (std::thread& thread : m_threads) {
        thread.join();
    }
}

std::vector<uint256> CHeaderHashWorkerPool::HashAll(const std::vector<const CBlockHeader*>& headers)
{
    std::vector<uint256> hashes(headers.size());
    std::lock_guard<std::mutex> job_lock(m_one_job_at_a_time);
    m_job_headers = &headers;
    m_job_hashes = &hashes;
    m_next_index = 0;

    const bool use_workers = !m_threads.empty() && headers.size() >= MIN_HEADERS_FOR_WORKERS;
    if (use_workers) {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_busy_workers = m_threads.size();
            ++m_job_id;
        }
        m_job_posted.notify_all();
    }

    HashUntilJobDone();

    if (use_workers) {
        std::unique_lock<std::mutex> lock(m_mutex);
        m_job_finished.wait(lock, [&] { return m_busy_workers == 0; });
    }
    m_job_headers = nullptr;
    m_job_hashes = nullptr;
    return hashes;
}

void CHeaderHashWorkerPool::WorkerLoop()
{
    uint64_t last_job_id = 0;
    while (true) {
        {
            std::unique_lock<std::mutex> lock(m_mutex);
            m_job_posted.wait(lock, [&] { return m_shutdown || m_job_id != last_job_id; });
            if (m_shutdown) return;
            last_job_id = m_job_id;
        }

        HashUntilJobDone();

        std::lock_guard<std::mutex> lock(m_mutex);
        if (--m_busy_workers == 0) {
            m_job_finished.notify_all();
        }
    }
}

void CHeaderHashWorkerPool::HashUntilJobDone()
{
    const std::vector<const CBlockHeader*>& headers = *m_job_headers;
    std::vector<uint256>& hashes = *m_job_hashes;
    // Each thread claims the next unhashed header until none is left.
    for (size_t i = m_next_index++; i < headers.size(); i = m_next_index++) {
        hashes[i] = headers[i]->GetHash();
    }
}

CHashDB::CHashDB(size_t nCacheSize, bool fMemory, bool fWipe) : CDBWrapper(GetDataDir() / "hashes", nCacheSize, fMemory, fWipe) {
}

uint256 CHashDB::GetHash(const CBlockHeader &block) {
    const uint256 header_id = HeaderId(block);
    uint256 hash;
    if (!LookupHash(block, header_id, hash)) {
        hash = block.GetHash();
        this->Write(block, hash);
        RememberHash(header_id, hash);
    }
    return hash;
}

std::vector<uint256> CHashDB::GetHashes(const std::vector<CBlockHeader>& headers) {
    std::vector<uint256> hashes(headers.size());
    std::vector<uint256> header_ids(headers.size());

    std::vector<size_t> miss_indexes;
    std::vector<const CBlockHeader*> miss_headers;
    for (size_t i = 0; i < headers.size(); ++i) {
        header_ids[i] = HeaderId(headers[i]);
        if (!LookupHash(headers[i], header_ids[i], hashes[i])) {
            miss_indexes.push_back(i);
            miss_headers.push_back(&headers[i]);
        }
    }
    if (miss_headers.empty()) return hashes;

    const std::vector<uint256> computed = m_worker_pool.HashAll(miss_headers);

    CDBBatch batch(*this);
    for (size_t j = 0; j < miss_indexes.size(); ++j) {
        const size_t i = miss_indexes[j];
        hashes[i] = computed[j];
        batch.Write(headers[i], hashes[i]);
        RememberHash(header_ids[i], hashes[i]);
    }
    this->WriteBatch(batch);
    return hashes;
}

bool CHashDB::LookupHash(const CBlockHeader& block, const uint256& header_id, uint256& hash) {
    {
        std::lock_guard<std::mutex> lock(m_recent_mutex);
        const auto it = m_recent_hashes.find(header_id);
        if (it != m_recent_hashes.end()) {
            hash = it->second;
            return true;
        }
    }
    if (!this->Read(block, hash)) return false;
    RememberHash(header_id, hash);
    return true;
}

void CHashDB::RememberHash(const uint256& header_id, const uint256& hash) {
    std::lock_guard<std::mutex> lock(m_recent_mutex);
    // Simply start over when full: during sync only the latest headers matter.
    if (m_recent_hashes.size() >= MAX_RECENT_HASHES) {
        m_recent_hashes.clear();
    }
    m_recent_hashes.emplace(header_id, hash);
}
