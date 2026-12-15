/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   zlib.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *  RFC 1951 DEFLATE Compressed Data Format Specification version 1.3
 *  RFC 1952 GZIP file format specification version 4.3
 *  RFC 7520 Examples of Protecting Content Using JSON Object Signing and Encryption (JOSE)
 *      5.9.  Compressed Content
 *          JOSE "zip":"DEF"
 *  RFC 2616 Hypertext Transfer Protocol -- HTTP/1.1
 *      3.5 Content Codings
 *          Content-Encoding: gzip
 *          Content-Encoding: compress
 *          Content-Encoding: deflate
 *
 * Revision History
 * Date         Name                Description
 */

#include <zlib.h>

#include <hotplace/sdk/base/nostd/cast.hpp>
#include <hotplace/sdk/io/basic/zlib.hpp>

namespace hotplace {
namespace io {

return_t zlib_deflate(zlib_windowbits_t windowbits, const binary_t& input, binary_t& output) { return zlib_deflate(windowbits, input.data(), input.size(), output); }

return_t zlib_inflate(zlib_windowbits_t windowbits, const binary_t& input, binary_t& output) { return zlib_inflate(windowbits, input.data(), input.size(), output); }

return_t zlib_deflate(zlib_windowbits_t windowbits, byte_t const* input, size_t size, binary_t& output) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == input) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        output.resize(0);

        int rc = Z_OK;
        binary_t buffer;
        z_stream defstream = {};
        defstream.zalloc = Z_NULL;
        defstream.zfree = Z_NULL;
        defstream.opaque = Z_NULL;
        defstream.avail_in = t_narrow_cast(size);
        defstream.next_in = (byte_t*)input;

        buffer.resize(1 << 10);

        int wbit = MAX_WBITS;
        switch (windowbits) {
            case zlib_windowbits_t::windowbits_deflate:
                wbit = -MAX_WBITS;
                break;
            case zlib_windowbits_t::windowbits_gzip:
                wbit = MAX_WBITS + 16;
                break;
            default:
                break;
        }

        deflateInit2(&defstream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, wbit, 8, Z_DEFAULT_STRATEGY);
        do {
            defstream.avail_out = t_narrow_cast(buffer.size());
            defstream.next_out = buffer.data();

            rc = deflate(&defstream, Z_FINISH);

            auto size = output.size();
            if (size < defstream.total_out) {
                output.insert(output.end(), buffer.data(), buffer.data() + defstream.total_out - size);
            }
            // cooltime = zlib_get_cooltime ();
            // if (cooltime) {
            //    msleep (cooltime);
            //}
        } while (Z_OK == rc);
        deflateEnd(&defstream);
    }
    __finally2 {}

    return ret;
}

return_t zlib_inflate(zlib_windowbits_t windowbits, byte_t const* input, size_t size, binary_t& output) {
    return_t ret = errorcode_t::success;

    __try2 {
        output.clear();
        if (nullptr == input) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        z_stream infstream = {};
        infstream.zalloc = Z_NULL;
        infstream.zfree = Z_NULL;
        infstream.opaque = Z_NULL;
        infstream.avail_in = t_narrow_cast(size);
        infstream.next_in = (byte_t*)input;

        int wbit = MAX_WBITS;
        switch (windowbits) {
            case zlib_windowbits_t::windowbits_deflate:
                wbit = -MAX_WBITS;
                break;
            case zlib_windowbits_t::windowbits_gzip:
                wbit = MAX_WBITS + 16;
                break;
            default:
                break;
        }

        int rc = inflateInit2(&infstream, wbit);
        if (Z_OK != rc) {
            ret = errorcode_t::bad_data;
            __leave2;
        }

        binary_t buffer(1 << 10);
        do {
            infstream.avail_out = t_narrow_cast(buffer.size());
            infstream.next_out = buffer.data();

            const uLong total_out_before = infstream.total_out;
            const uInt avail_in_before = infstream.avail_in;
            rc = inflate(&infstream, Z_NO_FLUSH);

            const size_t produced = static_cast<size_t>(infstream.total_out - total_out_before);
            if (produced) {
                output.insert(output.end(), buffer.data(), buffer.data() + produced);
            }

            if (Z_STREAM_END == rc) {
                break;
            }
            if (Z_OK != rc || (avail_in_before == infstream.avail_in && 0 == produced)) {
                ret = errorcode_t::bad_data;
                break;
            }
        } while (true);

        const int end_rc = inflateEnd(&infstream);
        if (errorcode_t::success == ret && Z_OK != end_rc) {
            ret = errorcode_t::bad_data;
        }
        if (errorcode_t::success != ret) {
            output.clear();
        }
    }
    __finally2 {}

    return ret;
}

return_t zlib_deflate(zlib_windowbits_t windowbits, const binary_t& input, stream_t* output) { return zlib_deflate(windowbits, input.data(), input.size(), output); }

return_t zlib_inflate(zlib_windowbits_t windowbits, const binary_t& input, stream_t* output) { return zlib_inflate(windowbits, input.data(), input.size(), output); }

return_t zlib_deflate(zlib_windowbits_t windowbits, byte_t const* input, size_t size, stream_t* output) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == input || nullptr == output) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        output->clear();

        int rc = Z_OK;
        binary_t buffer;
        z_stream defstream = {};
        defstream.zalloc = Z_NULL;
        defstream.zfree = Z_NULL;
        defstream.opaque = Z_NULL;
        defstream.avail_in = t_narrow_cast(size);
        defstream.next_in = (byte_t*)input;

        buffer.resize(1 << 10);

        int wbit = MAX_WBITS;
        switch (windowbits) {
            case zlib_windowbits_t::windowbits_deflate:
                wbit = -MAX_WBITS;
                break;
            case zlib_windowbits_t::windowbits_gzip:
                wbit = MAX_WBITS + 16;
                break;
            default:
                break;
        }

        deflateInit2(&defstream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, wbit, 8, Z_DEFAULT_STRATEGY);
        do {
            defstream.avail_out = t_narrow_cast(buffer.size());
            defstream.next_out = buffer.data();

            rc = deflate(&defstream, Z_FINISH);

            auto size = output->size();
            if (size < defstream.total_out) {
                output->write(buffer.data(), defstream.total_out - size);
            }
            // cooltime = zlib_get_cooltime ();
            // if (cooltime) {
            //    msleep (cooltime);
            //}
        } while (Z_OK == rc);
        deflateEnd(&defstream);
    }
    __finally2 {}

    return ret;
}

return_t zlib_inflate(zlib_windowbits_t windowbits, byte_t const* input, size_t size, stream_t* output) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == input || nullptr == output) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        output->clear();

        int rc = Z_OK;
        binary_t buffer;
        z_stream infstream = {};
        infstream.zalloc = Z_NULL;
        infstream.zfree = Z_NULL;
        infstream.opaque = Z_NULL;
        infstream.avail_in = t_narrow_cast(size);
        infstream.next_in = (byte_t*)input;

        buffer.resize(1 << 10);

        int wbit = MAX_WBITS;
        switch (windowbits) {
            case zlib_windowbits_t::windowbits_deflate:
                wbit = -MAX_WBITS;
                break;
            case zlib_windowbits_t::windowbits_gzip:
                wbit = MAX_WBITS + 16;
                break;
            default:
                break;
        }

        inflateInit2(&infstream, wbit);
        do {
            infstream.avail_out = t_narrow_cast(buffer.size());
            infstream.next_out = buffer.data();

            rc = inflate(&infstream, Z_NO_FLUSH);

            auto size = output->size();
            if (size < infstream.total_out) {
                output->write(buffer.data(), infstream.total_out - size);
            }
            // cooltime = zlib_get_cooltime ();
            // if (cooltime) {
            //    msleep (cooltime);
            //}
        } while (Z_OK == rc);
        inflateEnd(&infstream);
    }
    __finally2 {}

    return ret;
}

return_t zlib_deflate(zlib_windowbits_t windowbits, stream_t const* input, stream_t* output) {
    return_t rc = errorcode_t::success;

    __try2 {
        if (nullptr == input || nullptr == output) {
            rc = errorcode_t::invalid_parameter;
            __leave2;
        }

        rc = zlib_deflate(windowbits, input->data(), input->size(), output);
    }
    __finally2 {}

    return rc;
}

return_t zlib_inflate(zlib_windowbits_t windowbits, stream_t const* input, stream_t* output) {
    return_t rc = errorcode_t::success;

    __try2 {
        if (nullptr == input || nullptr == output) {
            rc = errorcode_t::invalid_parameter;
            __leave2;
        }

        rc = zlib_inflate(windowbits, input->data(), input->size(), output);
    }
    __finally2 {}

    return rc;
}

#define CHUNK 16384

int zlib_def(FILE* source, FILE* dest, int level) {
    int rc, flush;
    unsigned have;
    z_stream strm = {};
    unsigned char in[CHUNK];
    unsigned char out[CHUNK];

    /* allocate deflate state */
    strm.zalloc = Z_NULL;
    strm.zfree = Z_NULL;
    strm.opaque = Z_NULL;
    rc = deflateInit(&strm, level);
    if (rc != Z_OK) {
        return rc;
    }

    /* compress until end of file */
    do {
        auto cbread = fread(in, 1, CHUNK, source);
        strm.avail_in = t_narrow_cast(cbread);

        if (ferror(source)) {
            (void)deflateEnd(&strm);
            return Z_ERRNO;
        }
        flush = feof(source) ? Z_FINISH : Z_NO_FLUSH;
        strm.next_in = in;

        /* run deflate() on input until output buffer not full, finish
           compression if all of source has been read in */
        do {
            strm.avail_out = CHUNK;
            strm.next_out = out;
            rc = deflate(&strm, flush); /* no bad return value */
            // assert(rc != Z_STREAM_ERROR);  /* state not clobbered */
            have = CHUNK - strm.avail_out;
            if (fwrite(out, 1, have, dest) != have || ferror(dest)) {
                (void)deflateEnd(&strm);
                return Z_ERRNO;
            }
        } while (strm.avail_out == 0);
        // assert(strm.avail_in == 0);     /* all input will be used */

        /* done when last data in file processed */
    } while (flush != Z_FINISH);
    // assert(rc == Z_STREAM_END);        /* stream will be complete */

    /* clean up and return */
    (void)deflateEnd(&strm);
    return Z_OK;
}

int zlib_inf(FILE* source, FILE* dest) {
    int rc = Z_OK;
    unsigned have = 0;
    z_stream strm = {};
    unsigned char in[CHUNK];
    unsigned char out[CHUNK];

    /* allocate inflate state */
    strm.zalloc = Z_NULL;
    strm.zfree = Z_NULL;
    strm.opaque = Z_NULL;
    strm.avail_in = 0;
    strm.next_in = Z_NULL;
    rc = inflateInit(&strm);
    if (rc != Z_OK) {
        return rc;
    }

    /* decompress until deflate stream ends or end of file */
    do {
        auto cbread = fread(in, 1, CHUNK, source);
        strm.avail_in = t_narrow_cast(cbread);
        if (ferror(source)) {
            (void)inflateEnd(&strm);
            return Z_ERRNO;
        }
        if (strm.avail_in == 0) {
            break;
        }
        strm.next_in = in;

        /* run inflate() on input until output buffer not full */
        do {
            strm.avail_out = CHUNK;
            strm.next_out = out;
            rc = inflate(&strm, Z_NO_FLUSH);
            // assert(rc != Z_STREAM_ERROR);  /* state not clobbered */
            switch (rc) {
                case Z_NEED_DICT:
                    rc = Z_DATA_ERROR; /* and fall through */
                case Z_DATA_ERROR:
                case Z_MEM_ERROR:
                    (void)inflateEnd(&strm);
                    return rc;
            }
            have = CHUNK - strm.avail_out;
            if (fwrite(out, 1, have, dest) != have || ferror(dest)) {
                (void)inflateEnd(&strm);
                return Z_ERRNO;
            }
        } while (strm.avail_out == 0);

        /* done when inflate() says it's done */
    } while (rc != Z_STREAM_END);

    /* clean up and return */
    (void)inflateEnd(&strm);
    return rc == Z_STREAM_END ? Z_OK : Z_DATA_ERROR;
}

}  // namespace io
}  // namespace hotplace
