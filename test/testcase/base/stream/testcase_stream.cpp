/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_stream.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/test/testcase/base/sample.hpp>

void test_stream_binary_stream() {
    _test_case.begin("stream");
    return_t ret = errorcode_t::success;

    // Big-endian length-prefixed integer fields.
    binary_stream stream;
    stream.set_endian(true).append(static_cast<uint32>(0x12345678)).insert(0, static_cast<uint16>(4));
    const binary_t expect_wire = {0x00, 0x04, 0x12, 0x34, 0x56, 0x78};
    _test_case.assert(stream.get() == expect_wire, __FUNCTION__, "big-endian wire layout");

    size_t pos = 0;
    uint16 len = 0;
    uint32 data = 0;
    ret = stream.read(pos, len);
    _test_case.test(ret, __FUNCTION__, "read uint16 length");
    ret = stream.read(pos, data);
    _test_case.test(ret, __FUNCTION__, "read uint32 data");
    _test_case.assert(4 == len, __FUNCTION__, "length == 4");
    _test_case.assert(0x12345678 == data, __FUNCTION__, "data == 0x12345678");
    _test_case.assert(stream.size() == pos, __FUNCTION__, "cursor reaches exact end");

    // Signed integer bit patterns and native-endian conversion.
    binary_stream native;
    native.set_endian(false).append(static_cast<int16>(-2)).append(static_cast<uint32>(0x12345678));
    pos = 0;
    int16 signed_value = 0;
    uint32 unsigned_value = 0;
    ret = native.read(pos, signed_value);
    _test_case.test(ret, __FUNCTION__, "read native-endian int16");
    ret = native.read(pos, unsigned_value);
    _test_case.test(ret, __FUNCTION__, "read native-endian uint32");
    _test_case.assert(-2 == signed_value, __FUNCTION__, "signed value round-trip");
    _test_case.assert(0x12345678 == unsigned_value, __FUNCTION__, "native-endian uint32 round-trip");

    binary_stream integer_widths;
    integer_widths.set_endian(true)
        .append(static_cast<int8>(-8))
        .append(static_cast<int32>(-32))
        .append(static_cast<int64>(-64))
        .append(static_cast<uint8>(8))
        .append(static_cast<uint64>(64));
    pos = 0;
    int8 signed8 = 0;
    int32 signed32 = 0;
    int64 signed64 = 0;
    uint8 unsigned8 = 0;
    uint64 unsigned64 = 0;
    ret = integer_widths.read(pos, signed8);
    _test_case.test(ret, __FUNCTION__, "read int8");
    ret = integer_widths.read(pos, signed32);
    _test_case.test(ret, __FUNCTION__, "read int32");
    ret = integer_widths.read(pos, signed64);
    _test_case.test(ret, __FUNCTION__, "read int64");
    ret = integer_widths.read(pos, unsigned8);
    _test_case.test(ret, __FUNCTION__, "read uint8");
    ret = integer_widths.read(pos, unsigned64);
    _test_case.test(ret, __FUNCTION__, "read uint64");
    _test_case.assert(-8 == signed8 && -32 == signed32 && -64 == signed64, __FUNCTION__, "signed integer widths");
    _test_case.assert(8 == unsigned8 && 64 == unsigned64, __FUNCTION__, "unsigned integer widths");

    // Read 24-bit and 48-bit integers using the configured byte order.
    binary_stream wide_reads;
    wide_reads.set_endian(true)
        .append(static_cast<uint8>(0xaa))
        .append(static_cast<uint8>(0x12))
        .append(static_cast<uint8>(0x34))
        .append(static_cast<uint8>(0x56))
        .append(static_cast<uint8>(0xbb))
        .append(static_cast<uint8>(0x01))
        .append(static_cast<uint8>(0x23))
        .append(static_cast<uint8>(0x45))
        .append(static_cast<uint8>(0x67))
        .append(static_cast<uint8>(0x89))
        .append(static_cast<uint8>(0xab));
    pos = 1;
    uint32 value24 = 0;
    uint64 value48 = 0;
    ret = wide_reads.read24(pos, value24);
    _test_case.test(ret, __FUNCTION__, "read big-endian uint24");
    ++pos;  // Skip the separator byte between the 24-bit and 48-bit fields.
    ret = wide_reads.read48(pos, value48);
    _test_case.test(ret, __FUNCTION__, "read big-endian uint48");
    _test_case.assert(0x123456 == value24, __FUNCTION__, "uint24 value");
    _test_case.assert(0x0123456789abULL == value48, __FUNCTION__, "uint48 value");
    _test_case.assert(11 == pos, __FUNCTION__, "24/48-bit reads advance cursor by exact widths");

    binary_stream little_wide_reads;
    little_wide_reads.set_endian(false)
        .append(static_cast<uint8>(0x56))
        .append(static_cast<uint8>(0x34))
        .append(static_cast<uint8>(0x12))
        .append(static_cast<uint8>(0xab))
        .append(static_cast<uint8>(0x89))
        .append(static_cast<uint8>(0x67))
        .append(static_cast<uint8>(0x45))
        .append(static_cast<uint8>(0x23))
        .append(static_cast<uint8>(0x01));
    pos = 0;
    ret = little_wide_reads.read24(pos, value24);
    _test_case.test(ret, __FUNCTION__, "read little-endian uint24");
    ret = little_wide_reads.read48(pos, value48);
    _test_case.test(ret, __FUNCTION__, "read little-endian uint48");
    _test_case.assert(0x123456 == value24, __FUNCTION__, "little-endian uint24 value");
    _test_case.assert(0x0123456789abULL == value48, __FUNCTION__, "little-endian uint48 value");
    _test_case.assert(little_wide_reads.size() == pos, __FUNCTION__, "little-endian reads reach exact end");

    // Truncated wide integers and invalid cursors preserve both cursor and output.
    binary_stream short_wide;
    short_wide.append(static_cast<uint8>(0x12))
        .append(static_cast<uint8>(0x34))
        .append(static_cast<uint8>(0x56))
        .append(static_cast<uint8>(0x78))
        .append(static_cast<uint8>(0x9a));
    pos = 0;
    value24 = 0xaabbcc;
    ret = short_wide.read24(pos, value24);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "24-bit read accepts exact available width");
    _test_case.assert(0x123456 == value24 && 3 == pos, __FUNCTION__, "successful 24-bit read updates output and cursor");
    value48 = 0x112233445566ULL;
    ret = short_wide.read48(pos, value48);
    _test_case.assert(errorcode_t::out_of_range == ret, __FUNCTION__, "truncated 48-bit read is rejected");
    _test_case.assert(3 == pos, __FUNCTION__, "failed 48-bit read preserves cursor");
    _test_case.assert(0x112233445566ULL == value48, __FUNCTION__, "failed 48-bit read preserves output");

    pos = 3;
    value24 = 0xaabbcc;
    ret = short_wide.read24(pos, value24);
    _test_case.assert(errorcode_t::out_of_range == ret, __FUNCTION__, "truncated 24-bit read is rejected");
    _test_case.assert(3 == pos && 0xaabbcc == value24, __FUNCTION__, "failed 24-bit read preserves cursor and output");

    pos = static_cast<size_t>(-1);
    ret = short_wide.read48(pos, value48);
    _test_case.assert(errorcode_t::out_of_range == ret, __FUNCTION__, "maximum cursor is rejected for 48-bit read");
    _test_case.assert(static_cast<size_t>(-1) == pos, __FUNCTION__, "invalid 48-bit cursor is preserved");

    // Read byte sequences into an owned binary_t and a caller buffer.
    binary_t bytes;
    bytes.push_back(0xff);
    pos = 0;
    ret = stream.read(pos, 2, bytes);
    _test_case.test(ret, __FUNCTION__, "read binary_t");
    _test_case.assert((binary_t{0x00, 0x04} == bytes), __FUNCTION__, "binary_t output is replaced");
    byte_t copied[4] = {};
    ret = stream.read(pos, 4, copied, sizeof(copied));
    _test_case.test(ret, __FUNCTION__, "read byte buffer");
    _test_case.assert((0x12 == copied[0]) && (0x34 == copied[1]) && (0x56 == copied[2]) && (0x78 == copied[3]), __FUNCTION__, "byte buffer contents");

    // Zero-length reads are valid at the end of the input.
    binary_t empty;
    pos = stream.size();
    ret = stream.read(pos, 0, empty);
    _test_case.test(ret, __FUNCTION__, "zero-length read at end");
    _test_case.assert(stream.size() == pos, __FUNCTION__, "zero-length read does not advance");
    ret = stream.read(pos, 0, nullptr, 0);
    _test_case.test(ret, __FUNCTION__, "zero-length read accepts null destination");

    // Failed reads leave the cursor and output value unchanged.
    binary_stream short_stream;
    short_stream.append(static_cast<uint8>(0x12));
    pos = 0;
    uint16 unchanged = 0xabcd;
    ret = short_stream.read(pos, unchanged);
    _test_case.assert(errorcode_t::out_of_range == ret, __FUNCTION__, "truncated integer is rejected");
    _test_case.assert(error_category_t::error_category_severe == ret.category(), __FUNCTION__, "truncated integer is severe");
    _test_case.assert(0 == pos, __FUNCTION__, "failed integer read preserves cursor");
    _test_case.assert(0xabcd == unchanged, __FUNCTION__, "failed integer read preserves output");

    pos = 2;
    uint8 byte = 0x7f;
    ret = short_stream.read(pos, byte);
    _test_case.assert(errorcode_t::out_of_range == ret, __FUNCTION__, "cursor beyond end is rejected");
    _test_case.assert(2 == pos, __FUNCTION__, "out-of-range cursor is preserved");
    _test_case.assert(0x7f == byte, __FUNCTION__, "out-of-range output is preserved");

    pos = static_cast<size_t>(-1);
    ret = short_stream.read(pos, byte);
    _test_case.assert(errorcode_t::out_of_range == ret, __FUNCTION__, "maximum cursor is rejected without overflow");
    _test_case.assert(static_cast<size_t>(-1) == pos, __FUNCTION__, "maximum cursor is preserved");
    _test_case.assert(0x7f == byte, __FUNCTION__, "maximum cursor preserves output");

    pos = 0;
    const byte_t copied_before[4] = {copied[0], copied[1], copied[2], copied[3]};
    ret = short_stream.read(pos, 2, copied, sizeof(copied));
    _test_case.assert(errorcode_t::out_of_range == ret, __FUNCTION__, "byte read past end is rejected");
    _test_case.assert(0 == pos, __FUNCTION__, "failed byte read preserves cursor");
    _test_case.assert((copied[0] == copied_before[0]) && (copied[1] == copied_before[1]) && (copied[2] == copied_before[2]) && (copied[3] == copied_before[3]),
                      __FUNCTION__, "failed byte read preserves output");

    bytes.assign(1, 0xee);
    ret = short_stream.read(pos, 2, bytes);
    _test_case.assert(errorcode_t::out_of_range == ret, __FUNCTION__, "binary_t read past end is rejected");
    _test_case.assert(0 == pos, __FUNCTION__, "failed binary_t read preserves cursor");
    _test_case.assert((binary_t{0xee} == bytes), __FUNCTION__, "failed binary_t read preserves output");

    ret = short_stream.read(pos, 2, copied, 1);
    _test_case.assert(errorcode_t::insufficient_buffer == ret, __FUNCTION__, "small destination is rejected");
    _test_case.assert(0 == pos, __FUNCTION__, "small destination preserves cursor");

    ret = short_stream.read(pos, 1, nullptr, 1);
    _test_case.assert(errorcode_t::invalid_pointer == ret, __FUNCTION__, "null destination is rejected");
    _test_case.assert(0 == pos, __FUNCTION__, "null destination preserves cursor");
}

void test_stream_binary_stream_insert() {
    _test_case.begin("stream");

    // Integer insertion at the beginning, middle, and exact end.
    binary_stream integers;
    integers.set_endian(true).append(static_cast<uint16>(0x1122)).append(static_cast<uint16>(0x5566));
    integers.insert(2, static_cast<uint16>(0x3344));
    integers.insert(0, static_cast<uint16>(0x7788));
    integers.insert(integers.size(), static_cast<uint16>(0x99aa));
    const binary_t expect_integers = {0x77, 0x88, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x99, 0xaa};
    _test_case.assert(expect_integers == integers.get(), __FUNCTION__, "integer insert at beginning, middle, and end");

    // Insertion into an empty stream at offset zero.
    binary_stream empty;
    empty.set_endian(true).insert(0, static_cast<uint32>(0x01020304));
    _test_case.assert((binary_t{0x01, 0x02, 0x03, 0x04} == empty.get()), __FUNCTION__, "integer insert into empty stream");

    // 24-bit and 48-bit integer insertion use the configured byte order.
    binary_stream wide;
    wide.set_endian(true).append(static_cast<uint8>(0xaa)).append(static_cast<uint8>(0xbb));
    wide.insert24(1, 0x123456);
    wide.insert48(wide.size(), 0x0123456789ab);
    const binary_t expect_wide = {0xaa, 0x12, 0x34, 0x56, 0xbb, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab};
    _test_case.assert(expect_wide == wide.get(), __FUNCTION__, "24-bit middle and 48-bit end insertion");

    binary_stream wide_empty;
    wide_empty.set_endian(true).insert24(0, 0xabcdef).insert48(3, 0x0123456789ab);
    const binary_t expect_wide_empty = {0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab};
    _test_case.assert(expect_wide_empty == wide_empty.get(), __FUNCTION__, "24/48-bit insertion into empty stream");

    // Raw binary_t insertion at a middle position and at the end.
    binary_stream blocks;
    blocks.append(static_cast<uint8>(0x10)).append(static_cast<uint8>(0x40));
    const binary_t payload = {0x20, 0x30};
    blocks.insert(1, payload);
    blocks.insert(blocks.size(), payload);
    const binary_t expect_blocks = {0x10, 0x20, 0x30, 0x40, 0x20, 0x30};
    _test_case.assert(expect_blocks == blocks.get(), __FUNCTION__, "binary_t insertion at middle and end");

    binary_stream blocks_empty;
    blocks_empty.insert(0, payload);
    _test_case.assert(payload == blocks_empty.get(), __FUNCTION__, "binary_t insertion into empty stream");

    // Inserting the stream's own buffer must use a stable snapshot.
    binary_stream self;
    self.append(static_cast<uint8>(1)).append(static_cast<uint8>(2)).append(static_cast<uint8>(3));
    self.insert(1, self.get());
    const binary_t expect_self = {1, 1, 2, 3, 2, 3};
    _test_case.assert(expect_self == self.get(), __FUNCTION__, "self insertion");

    // insert_n supports the end position and an initially empty stream.
    binary_stream repeated;
    repeated.append(static_cast<uint8>(0x11)).append(static_cast<uint8>(0x22));
    repeated.insert_n(1, 2, 0xee);
    repeated.insert_n(repeated.size(), 2, 0xaa);
    const binary_t expect_repeated = {0x11, 0xee, 0xee, 0x22, 0xaa, 0xaa};
    _test_case.assert(expect_repeated == repeated.get(), __FUNCTION__, "insert_n in middle and at end");

    binary_stream repeated_empty;
    repeated_empty.insert_n(0, 3, 0x5a);
    _test_case.assert((binary_t{0x5a, 0x5a, 0x5a} == repeated_empty.get()), __FUNCTION__, "insert_n into empty stream");

    // Positions beyond the current end are rejected as no-ops.
    const binary_t before_invalid = integers.get();
    integers.insert(integers.size() + 1, static_cast<uint16>(0xffff));
    _test_case.assert(before_invalid == integers.get(), __FUNCTION__, "integer insert beyond end is unchanged");
    integers.insert24(integers.size() + 1, 0xffffff);
    _test_case.assert(before_invalid == integers.get(), __FUNCTION__, "insert24 beyond end is unchanged");
    integers.insert48(integers.size() + 1, 0xffffffffffff);
    _test_case.assert(before_invalid == integers.get(), __FUNCTION__, "insert48 beyond end is unchanged");
    integers.insert(integers.size() + 1, payload);
    _test_case.assert(before_invalid == integers.get(), __FUNCTION__, "binary_t insert beyond end is unchanged");
    integers.insert_n(integers.size() + 1, 2, 0xff);
    _test_case.assert(before_invalid == integers.get(), __FUNCTION__, "insert_n beyond end is unchanged");
}

void test_stream_binary_stream_erase() {
    _test_case.begin("stream");

    binary_stream stream;
    stream.append(static_cast<uint8>(0x10)).append(static_cast<uint8>(0x20)).append(static_cast<uint8>(0x30)).append(static_cast<uint8>(0x40));
    stream.erase(1, 2);
    _test_case.assert((binary_t{0x10, 0x40} == stream.get()), __FUNCTION__, "erase a middle byte range");

    stream.erase(0, 1).erase(0, 1);
    _test_case.assert(stream.empty(), __FUNCTION__, "chain erasures at the beginning and end");

    binary_stream empty;
    empty.erase(0, 0);
    _test_case.assert(empty.empty(), __FUNCTION__, "zero-length erase at the end is unchanged");

    binary_stream bounded;
    bounded.append(static_cast<uint8>(0xaa)).append(static_cast<uint8>(0xbb)).append(static_cast<uint8>(0xcc));
    const binary_t before_invalid = bounded.get();
    bounded.erase(bounded.size() + 1, 0).erase(2, 2).erase(bounded.size(), 1);
    _test_case.assert(before_invalid == bounded.get(), __FUNCTION__, "invalid erase ranges leave the stream unchanged");
}

void test_stream_i128() {
    _test_case.begin("stream");
#ifdef __SIZEOF_INT128__
    ansi_string stream;

    // int8 — [-128 : 127]
    // int16 — [-32768 : 32767]
    // int32 — [-2147483648 : 2147483647]
    // int64 — [-9223372036854775808 : 9223372036854775807]
    // int128 — [-170141183460469231731687303715884105728 : 170141183460469231731687303715884105727]
    // int256 — [-57896044618658097711785492504343953926634992332820282019728792003956564819968 :
    // 57896044618658097711785492504343953926634992332820282019728792003956564819967]

    // uint8 — [0 : 255]
    // uint16 — [0 : 65535]
    // uint32 — [0 : 4294967295]
    // uint64 — [0 : 18446744073709551615]
    // uint128 — [0 : 340282366920938463463374607431768211455]
    // uint256 — [0 : 115792089237316195423570985008687907853269984665640564039457584007913129639935]

    stream.printf("%I128i", (int128)((int128)0x7fffffff << 32) + 0xffffffff);  // int64 9223372036854775807
    _test_case.assert(stream == "9223372036854775807", __FUNCTION__, "signed int64 max %s", stream.c_str());
    {
        test_case_notimecheck notimecheck(_test_case);
        _logger->writeln(stream.c_str());
        stream.clear();
    }

    stream.printf("%I128i", (int128)((int128)0x7fffffffffffffff << 64) + 0xffffffffffffffff);  // int128 170141183460469231731687303715884105727
    _test_case.assert(stream == "170141183460469231731687303715884105727", __FUNCTION__, "signed int128 max %s", stream.c_str());
    {
        test_case_notimecheck notimecheck(_test_case);
        _logger->writeln(stream.c_str());
        stream.clear();
    }

    stream.printf("%I128u", (uint128)atoi128("170141183460469231731687303715884105727"));  // 170141183460469231731687303715884105727
    _test_case.assert(stream == "170141183460469231731687303715884105727", __FUNCTION__, "signed int128 max %s", stream.c_str());
    {
        test_case_notimecheck notimecheck(_test_case);
        _logger->writeln(stream.c_str());
        stream.clear();
    }

    stream.printf("%I128u", (uint128)((uint128)0xffffffffffffffff << 64) + 0xffffffffffffffff);  // 340282366920938463463374607431768211455
    _test_case.assert(stream == "340282366920938463463374607431768211455", __FUNCTION__, "unsigned int128 max %s", stream.c_str());
    {
        test_case_notimecheck notimecheck(_test_case);
        _logger->writeln(stream.c_str());
        stream.clear();
    }

    stream.printf("%I128u", (uint128)-1);  // 340282366920938463463374607431768211455
    _test_case.assert(stream == "340282366920938463463374607431768211455", __FUNCTION__, "unsigned int128 max %s", stream.c_str());
    {
        test_case_notimecheck notimecheck(_test_case);
        _logger->writeln(stream.c_str());
        stream.clear();
    }

    stream.printf("%I128u", (uint128)atou128("340282366920938463463374607431768211455"));  // 340282366920938463463374607431768211455
    _test_case.assert(stream == "340282366920938463463374607431768211455", __FUNCTION__, "unsigned int128 max %s", stream.c_str());
    {
        test_case_notimecheck notimecheck(_test_case);
        _logger->writeln(stream.c_str());
        stream.clear();
    }

    stream.printf("%I128i", (int128)((int128)0x8000000000000000 << 64) + 0x0000000000000000);  // -170141183460469231731687303715884105728
    _test_case.assert(stream == "-170141183460469231731687303715884105728", __FUNCTION__, "signed int128 min %s", stream.c_str());
    {
        test_case_notimecheck notimecheck(_test_case);
        _logger->writeln(stream.c_str());
        stream.clear();
    }

    stream.printf("%I128i", atoi128("-170141183460469231731687303715884105728"));  // -170141183460469231731687303715884105728
    _test_case.assert(stream == "-170141183460469231731687303715884105728", __FUNCTION__, "signed int128 min %s", stream.c_str());
    {
        test_case_notimecheck notimecheck(_test_case);
        _logger->writeln(stream.c_str());
        stream.clear();
    }
#endif
}

void test_stream_getline() {
    _test_case.begin("stream");
    return_t ret = errorcode_t::success;
    ansi_string stream(" line1 \nline2 \n  line3\nline4");
    ansi_string line;

    size_t pos = 0;
    size_t brk = 0;
    int l = 0;

    _test_case.reset_time();
    while (1) {
        ret = stream.getline(pos, &brk, line);
        if (errorcode_t::success != ret) {
            break;
        }
        line.rtrim();

        {
            test_case_notimecheck notimecheck(_test_case);
            _logger->writeln("%.*s", (unsigned)line.size(), line.c_str());
            l++;
        }

        pos = brk + 1;
    }
    _test_case.assert(4 == l, __FUNCTION__, "getline");
}

template <typename TYPE>
void t_test_rule_of_5(const std::string& name) {
    //  -fsanitize=address -fno-omit-frame-pointer -g

    _logger->writeln(name);

    {
        TYPE a("hello");
        TYPE b = a;  // copy ctor
        _logger->writeln("a       = %s", a.c_str());
        _logger->writeln("b(copy) = %s", b.c_str());
    }
    {
        TYPE a("hello");
        TYPE b;
        b = a;  // copy assignment
        _logger->writeln("a       = %s", a.c_str());
        _logger->writeln("b(copy) = %s", b.c_str());
    }
    {
        TYPE a("hello");
        TYPE b = std::move(a);  // move ctor
        _logger->writeln("a       = %s", a.c_str());
        _logger->writeln("b(move) = %s", b.c_str());
    }
    {
        TYPE a("hello");
        TYPE b;
        b = std::move(a);  // move assignment
        _logger->writeln("a       = %s", a.c_str());
        _logger->writeln("b(move) = %s", b.c_str());
    }
    {
        // map insert (copy ctor)
        std::map<int, TYPE> m;
        TYPE t("Alice");
        m.emplace(1, t);
    }
    {
        // operator[] (default + assignment)
        std::map<int, TYPE> m;
        m[1] = TYPE("Bob");
    }
    {
        // emplace (move)
        std::map<int, TYPE> m;
        m.emplace(1, TYPE("Charlie"));
    }
    {
        TYPE a("hello");
        TYPE b;
        a = a;  // self assignment (X)
        _logger->writeln("a       = %s", a.c_str());
        b = a;  // copy assignment
        _logger->writeln("a       = %s", a.c_str());
        _logger->writeln("b(copy) = %s", b.c_str());
        b = std::move(a);  // move assignment
        _logger->writeln("a       = %s", a.c_str());
        _logger->writeln("b(move) = %s", b.c_str());
    }
    {
        // vector (reallocation → move/copy explosion)
        std::vector<TYPE> v;
        for (int i = 0; i < 10; ++i) {
            v.push_back(TYPE("Temp"));
        }
    }
    _test_case.assert(true, __FUNCTION__, "see sanitize log");
}

void test_stream_basic_stream() {
    _test_case.begin("stream");
    t_test_rule_of_5<basic_stream>("basic_stream");

    // see also valist or sprintf
    basic_stream bs;
    valist va;
    va << 256 << "hello world" << 3.141592;
    bs.vaprintf(R"(value={1:04x}, value="{2:-15s}", value={3:le})", va);
    _logger->writeln(bs);
    _test_case.assert(bs == R"(value=0x0100, value="hello world    ", value=3.141592e+00)", __FUNCTION__, "format string syntax");

    const char* expect = "1234hello world 3.141592";

    // test operator <<
    // ((((((bs2 << 1) << 2) << 3) << 4) << "hello") << ' ') << 3.14;
    basic_stream bs2;
    // byte_t and uint8
    bs2 << (uint8)1 << (uint16)2 << (uint32)3 << (uint64)4 << "hello world" << ' ' << 3.141592;
    _logger->writeln(bs2);
    _test_case.assert(bs2 == expect, __FUNCTION__, "operator <<");

    // test operator +=
    // bs3 += (uint8)1 += (uint16)2 += (uint32)3 += (uint64)4 += "hello world" += ' ' += 3.141592;
    // bs3 += (1 += (2 += (3 += (4 += ("hello" += (' ' += 3.14))))));
    basic_stream bs3;
    bs3 += (uint8)1;
    bs3 += (uint16)2;
    bs3 += (uint32)3;
    bs3 += (uint64)4;
    bs3 += "hello world";
    bs3 += ' ';
    bs3 += 3.141592;
    _logger->writeln(bs3);
    _test_case.assert(bs3 == expect, __FUNCTION__, "operator +=");

    basic_stream bs4;
    ((((((bs4 += (uint8)1) += (uint16)2) += (uint32)3) += (uint64)4) += "hello world") += ' ') += 3.141592;
    _logger->writeln(bs4);
    _test_case.assert(bs4 == expect, __FUNCTION__, "operator +=");
}

void test_stream_vtprintf() {
    _test_case.begin("stream");
    basic_stream bs;
    variant v;

    v.set((int32)10);
    vtprintf(&bs, v);

    v.set_str_new("sample");
    vtprintf(&bs, v);

    _logger->writeln(bs.c_str());

    _test_case.assert(true, __FUNCTION__, "vtprintf");
}

void test_stream_autoindent() {
    _test_case.begin("stream");
    basic_stream bs;
    bs.autoindent(2);
    bs.printf("test\ntest");
    const char* expect = "  test\n  test";
    _logger->writeln(bs);
    _test_case.assert(bs == expect, __FUNCTION__, "indent");
}

void test_stream_split() {
    _test_case.begin("stream");
    const size_t testsize = 0x410;  // 1024 + 16
    const size_t testfragsize = 0x80;
    binary_t block;
    for (size_t i = 0; i < testsize; i++) {
        block.push_back((byte_t)(i % 0x100));
    }

    typedef std::map<size_t, size_t> split_table;
    split_table table1;
    split_table expect1 = {{0x0, 0x80}, {0x80, 0x80}, {0x100, 0x80}, {0x180, 0x80}, {0x200, 0x80}, {0x280, 0x80}, {0x300, 0x80}, {0x380, 0x80}, {0x400, 0x10}};
    auto lambda1 = [&](const byte_t* stream, size_t size, size_t fragoffset, size_t fragsize) -> void {
        table1.emplace(fragoffset, fragsize);
        _logger->writeln("split @0x%03zx [0x%zx]", fragoffset, fragsize);
        // _logger->dump(stream + fragoffset, fragsize, 16, 3);
    };
    split(block, testfragsize, lambda1);
    _test_case.assert(table1 == expect1, __FUNCTION__, "split");

    split_table table2;
    split_table expect2 = {{0x0, 0x70}, {0x70, 0x80}, {0x0f0, 0x80}, {0x170, 0x80}, {0x1f0, 0x80}, {0x270, 0x80}, {0x2f0, 0x80}, {0x370, 0x80}, {0x3f0, 0x20}};
    auto lambda2 = [&](const byte_t* stream, size_t size, size_t fragoffset, size_t fragsize) -> void {
        table2.emplace(fragoffset, fragsize);
        _logger->writeln("split @0x%03zx [0x%zx]", fragoffset, fragsize);
        // _logger->dump(stream + fragoffset, fragsize, 16, 3);
    };
    split(block, testfragsize, 0x10, lambda2);
    _test_case.assert(table2 == expect2, __FUNCTION__, "split");
}

void test_stream_split2() {
    _test_case.begin("stream");
    /**
     * input
     *   group #0 "group0" size 100
     *   group #1 "group1" size 210
     *   group #2 "group2" size 30
     *   group #3 "group3" size 0
     *   segment size 80
     * output
     *   segment #0 group #0 "group0" offset 0 size 80
     *   segment #1 group #0 "group0" offset 80 size 20
     *   segment #1 group #1 "group1" offset 0 size 60
     *   segment #2 group #1 "group1" offset 60 size 80
     *   segment #3 group #1 "group1" offset 140 size 70
     *   segment #3 group #2 "group2" offset 0 size 10
     *   segment #4 group #2 "group2" offset 10 size 20
     *   segment #4 group #3 "group3" offset 0 size 0
     */
    struct expect_table_t {
        int segment;
        int group;
        std::string desc;
        size_t offset;
        size_t size;
    } expect_table[] = {
        {0, 0, "group0", 0, 80},   {1, 0, "group0", 80, 20}, {1, 1, "group1", 0, 60},  {2, 1, "group1", 60, 80},
        {3, 1, "group1", 140, 70}, {3, 2, "group2", 0, 10},  {4, 2, "group2", 10, 20}, {4, 3, "group3", 0, 0},
    };

    binary_t group0;
    binary_t group1;
    binary_t group2;
    binary_t group3;
    group0.resize(100);
    group1.resize(210);
    group2.resize(30);

    splitter<std::string> spl;
    spl.set_segment_size(80);
    spl.add(std::move(group0), std::move(std::string("group0")));
    spl.add(std::move(group1), std::move(std::string("group1")));
    spl.add(std::move(group2), std::move(std::string("group2")));
    spl.add(std::move(group3), std::move(std::string("group3")));
    size_t idx = 0;
    int segment = -1;
    int group = -1;
    const char* routine = __FUNCTION__;
    auto lambda = [&](uint32 flags, const byte_t* stream, size_t size, size_t fragoffset, size_t fragsize, const std::string& desc) -> void {
        std::string comments;
        if (splitter_flag_t::splitter_new_segment & flags) {
            ++segment;
            comments += "new segment";
        }
        if (splitter_flag_t::splitter_new_group & flags) {
            ++group;
            if (false == comments.empty()) {
                comments += " & ";
            }
            comments += "new group";
        }

        auto expect = expect_table[idx++];
        bool test = false;
        test = (expect.segment == segment) && (expect.group == group) && (expect.desc == desc) && (expect.offset == fragoffset) && (expect.size == fragsize);
        _test_case.assert(test, routine, R"(segment #%i group #%i "%s" size %zi fragment offset %zi fragment size %zi %s)", segment, group, desc.c_str(), size,
                          fragoffset, fragsize, comments.c_str());

        // dump if necessary
    };
    spl.run(lambda);
}

void test_stream_split3() {
    _test_case.begin("stream");
    // Model bounded segment packing analogous to the splitter used by dtls_record_publisher.

    uint16 segment_size = 500;
    std::list<uint16> temp;

    // push_back(N) N must less than or equal segment_size

    temp.push_back(200);
    temp.push_back(300);

    temp.push_back(400);

    temp.push_back(400);
    temp.push_back(50);

    size_t size = 0;
    std::list<std::queue<uint16>> container;
    std::queue<uint16> q;
    for (auto item : temp) {
        if (size + item > segment_size) {
            container.push_back(std::move(q));
            size = 0;
        }

        q.push(item);
        size += item;
    }
    if (false == q.empty()) {
        container.push_back(std::move(q));
    }

    std::list<std::queue<uint16>> expect;
    {
        // {{200, 300}, {400}, {400, 50}};
        std::queue<uint16> qitem;
        qitem.push(200);
        qitem.push(300);
        expect.push_back(std::move(qitem));
        qitem.push(400);
        expect.push_back(std::move(qitem));
        qitem.push(400);
        qitem.push(50);
        expect.push_back(std::move(qitem));
    }
    _test_case.assert(container == expect, __FUNCTION__, "segmentation");
}

void testcase_stream() {
    test_stream_binary_stream();
    test_stream_binary_stream_insert();
    test_stream_binary_stream_erase();
    test_stream_basic_stream();
    test_stream_i128();
    test_stream_getline();
    test_stream_vtprintf();
    test_stream_autoindent();
    test_stream_split();
    test_stream_split2();
    test_stream_split3();
}
