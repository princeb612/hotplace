/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   file_stream.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_IO_STREAM_FILESTREAM__
#define __HOTPLACE_SDK_IO_STREAM_FILESTREAM__

#include <stdarg.h>
#include <stdio.h>

#include <hotplace/sdk/io/stream/stream.hpp>
#if defined __linux__
#include <sys/file.h>  // flock
#include <sys/mman.h>  // mmap
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace hotplace {
namespace io {

#if defined __linux__
// 64bit off_t, lseek, fstat
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif
#endif

/**
 * @brief filestream
 * @example
 *          file_stream fs;
 *          ret = fs.open ("filename", filestream_flag_t::open_write);
 *          if (errorcode_t::success == ret) {
 *              fs.seek (0, nullptr, FILE_END); // append
 *              fs.printf ("test");
 *              fs.close ();
 *          }
 */
class HOTPLACE_IO_API file_stream : public stream_t {
   public:
    /**
     * @brief constructor

     * @remarks
     * @sa
     */
    file_stream();
    file_stream(const file_stream& other) = delete;
    /**
     * @brief constructor
     * @param[in] filename - (const char*)
     * @param[in] mode - (uint32) see FILESTREAM_OPEN_FLAG
     */
    file_stream(const char* filename, uint32 mode = filestream_flag_t::open_existing);

    /**
     * @brief destructor

     * @remarks
     * @sa
     */
    virtual ~file_stream();

    /**
     * @brief getter

     *          STREAM_TYPE_MEMORY  메모리
     *          STREAM_TYPE_FILE    파일
     * @remarks
     * @sa
      * @return The stream type associated with this file stream.
     */
    stream_type_t get_stream_type();

    /**
     * @brief data

     * @remarks
     * @sa
      * @return Pointer to the mapped file data, or nullptr when no file mapping is active.
     */
    virtual byte_t* data() const;
    /**
     * @brief size

     * @remarks
     * @sa
      * @return Current file size in bytes; returns zero when the file is not open or has no contents.
     */
    virtual uint64 size() const;

    /**
     * @brief

     * @remarks
     * @sa
      * @return True when the underlying file handle is open; false otherwise.
     */
    bool is_open() const;
    /**
     * @brief open
     * @param[in] filename - (LPCTSTR) filename
     * @param[in] mode - (uint32) see filestream_flag_t
     * @return error code (see error.hpp)
     * @remarks
     * @sa
     */
    return_t open(const char* filename, uint32 mode = filestream_flag_t::open_existing);
#if defined _WIN32 || defined _WIN64
    return_t open(const wchar_t* filename, uint32 mode = filestream_flag_t::open_existing);
#endif
    /**
     * @brief
     * @return errorcode_t::success; the current implementation does not propagate the operating-system close result.
     * @remarks
     * @sa
     */
    return_t close();
    /**
     * @brief

     * @remarks
     * @sa
      * @return Error code (see error.hpp) indicating the result of clearing the stream buffer.
     */
    virtual return_t clear();
    virtual bool empty() const;
    virtual bool occupied() const;
    /**
     * @brief

      * @return errorcode_t::success. The current implementation does not propagate platform flush API failures.
     * @remarks
     * @sa
     */
    virtual return_t flush();
    /**
     * @brief

     * @remarks
     * @sa
      * @return True when a file mapping and mapped data pointer are active; false otherwise.
     */
    bool is_mmapped() const;
    /**
     * @brief mmap, filemap

     * @remarks
     * @sa
      * @return Error code (see error.hpp); returns not_open when the file is not open and reports mapping failures.
     */
    return_t begin_mmap();
    /**
     * @brief munmap

     * @remarks
     * @sa
      * @return Error code (see error.hpp); returns success when no mapping is active or after releasing the mapping.
     */
    return_t end_mmap();
    /**
     * @brief truncate

     * @remarks
     * @sa
     */
    void truncate(size_t file_pos);
    /**
     * @brief seek
     * @param[in] file_pos - (int64)  position
     * @param[in] method - (uint32)
     *                                      FILE_BEGIN
     *                                      FILE_CURRENT
     *                                      FILE_END

     * @remarks
     *          replacement
     *          void Seek(LONG lPosLo, PLONG plPosLo, PLONG plPosHi, uint32 method);
     * @sa
     */
    void seek(int64 file_pos, uint32 method);
    /**
     * @brief printf
     * @param[in] fmt - (LPCTSTR)

     * @remarks
     * @sa
      * @return Error code (see error.hpp) indicating whether the temporary formatting buffer was produced; the subsequent file write result is not propagated.
     */
    virtual return_t printf(const char* fmt, ...);

    /**
     * @brief vprintf
     * @param[in] fmt - (LPCTSTR)
     * @param[in] ap - (va_list)

     * @remarks
     * @sa
      * @return Error code (see error.hpp) indicating the result of formatting and writing the formatted text.
     */
    virtual return_t vprintf(const char* fmt, va_list ap);

    /**
     * @brief write
     * @param[in] data - (const void*)
     * @param[in] size - (size_t)

     * @remarks
     * @sa
      * @return Error code (see error.hpp) indicating whether the requested bytes were written.
     */
    virtual return_t write(const void* data, size_t size);
    virtual return_t fill(size_t l, char c);
    /**
     * @brief read
     * @param[out] data - (void*) Receives bytes read from the file.
     * @param[in] size - (size_t) Maximum number of bytes to read.
     * @param[out] size_read - (size_t*) Receives the number of bytes actually read when non-null.

     * @remarks
      * @return Error code (see error.hpp); invalid_parameter is returned for a null data pointer or zero size.
     */
    return_t read(void* data, size_t size, size_t* size_read);

#if 0
    /**
     * @brief
     * @param[out] time_created - (FILETIME*)
     * @param[out] time_last_accessed - (FILETIME*)
     * @param[out] time_last_written - (FILETIME*)
     */
    void get_filetime (FILETIME* time_created, FILETIME* time_last_accessed, FILETIME* time_last_written);
    /**
     * @brief
     * @param[in] time_created - (FILETIME*)
     * @param[in] time_last_accessed - (FILETIME*)
     * @param[in] time_last_written - (FILETIME*)
     */
    void set_filetime (FILETIME* time_created, FILETIME* time_last_accessed, FILETIME* time_last_written);
#endif

    operator handle_t();

   protected:
   private:
    /**
     * @brief   do nothing
     */
    virtual void autoindent(uint8 indent);

    void resize(size_t bytes) override;

    stream_type_t _stream_type;
#if defined __linux__
    int _file_handle;
#elif defined _WIN32 || defined _WIN64
    HANDLE _file_handle;
#endif
    uint32 _mode;
    uint32 _access;
    uint32 _share;
    uint32 _create;
    void* _filemap_handle;
    byte_t* _file_data;
    uint64 _filesize;

#if defined _WIN32 || defined _WIN64
    OVERLAPPED _win32_ov;
#endif
    uint32 _flags;
};

}  // namespace io
}  // namespace hotplace

#endif
