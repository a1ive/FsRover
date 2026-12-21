/* Indexed ReFS lookup, extent reads and compression-table regression probes. */
#define main refs_review_main
#include "refs_review_probe.c"
#undef main

static unsigned failures;
#define CHECK(expr) do { checks++; if (!(expr)) { failures++; fprintf(stderr, "FAIL line %u: %s (%s)\n", __LINE__, #expr, grub_errmsg); } } while (0)

static void put16(unsigned char *p, unsigned n)
{
	grub_uint16_t value = grub_cpu_to_le16((grub_uint16_t) n);
	memcpy(p, &value, 2);
}

static unsigned char *
start_table(unsigned block, int index, unsigned count)
{
	unsigned char *p, *t;
	node(block, "MSB+", 0, 0);
	p = media + block * block_size;
	put32(p + 0x50, 4);
	t = p + 0x54;
	put32(t, 0x24); t[0xD] = (unsigned char) index;
	put32(t + 0x10, 0x3000); put32(t + 0x14, count);
	put32(t + 0x20, 0x3000 + 4 * count);
	return t;
}

static void
row(unsigned char *t, unsigned i, const unsigned char *key, unsigned klen,
	const unsigned char *value, unsigned vlen)
{
	unsigned off = 0x40 + i * 256;
	unsigned char *p = t + off;
	put32(t + 0x3000 + 4 * i, off);
	put32(p, 16 + klen + vlen); put16(p + 4, 16); put16(p + 6, klen);
	put16(p + 10, 16 + klen); put16(p + 12, vlen);
	memcpy(p + 16, key, klen); memcpy(p + 16 + klen, value, vlen);
}

static unsigned
name_key(unsigned char *key, const char *name)
{
	unsigned i, n = (unsigned) strlen(name);
	memset(key, 0, 128); put16(key, REFS_KEY_DIRENT); put16(key + 2, REFS_DIRENT_LONG);
	for (i = 0; i < n; i++) put16(key + 4 + 2 * i, (unsigned char) name[i]);
	return 4 + 2 * n;
}

static void
metadata_node_cases(void)
{
	static const unsigned chunks[] = { 4, 2, 1, 1, 1 };
	const grub_uint64_t physical[] = { 8, 9, 17, 18 };
	struct grub_refs_ref reference = { .block = { 8, 9, 0, 18 }, .type = 1 };
	struct grub_disk disk = {0};
	struct grub_refs_data d = {0};
	unsigned char output[65536];
	unsigned bytes, i, shift;

	fixture(3, 14, 1, 2);
	d.disk = &disk;
	d.volume_blocks = d.linear_limit = 128;
	d.header_size = 0x50;
	disk.read_hook = count_hook;
	disk.read_hook_data = &bytes;
	for (shift = 12; shift <= 16; shift++)
	{
		block_size = d.cluster_size = 1U << shift;
		d.cluster_shift = shift;
		d.chunk_count = chunks[shift - 12];
		d.block_size = d.cluster_size * d.chunk_count;
		for (i = 0; i < d.chunk_count; i++)
			memset(media + (8 + i) * block_size, (int) (8 + i), block_size);
		node(8, "SUPB", 0, 0);
		seal_fixed(8, 0, 0);
		bytes = 0;
		CHECK(grub_refs_read_fixed_node(&d, 8, 0, output) == GRUB_ERR_NONE);
		CHECK(bytes == block_size && !memcmp(output, media + 8 * block_size, bytes));
	}

	/* Two contiguous pairs separated by a gap. The header supplies cluster 17. */
	block_size = d.cluster_size = 4096;
	d.cluster_shift = 12;
	d.chunk_count = 4;
	d.block_size = 16384;
	for (i = 0; i < 4; i++)
		memset(media + physical[i] * block_size, (int) physical[i], block_size);
	node(8, "MSB+", 0, 0);
	for (i = 0; i < 4; i++)
		put64(media + 8 * block_size + REFS_NODE_SELF_BLOCKS + i * 8, physical[i]);
	for (i = 0; i < 4; i++)
		memcpy(output + i * block_size, media + physical[i] * block_size, block_size);
	reference.digest = test_crc(0, output, 16384);
	memset(output, 0, sizeof(output));
	bytes = 0;
	CHECK(grub_refs_read_node(&d, &reference, output) == GRUB_ERR_NONE);
	CHECK(bytes == d.block_size);
	for (i = 0; i < 4; i++)
		CHECK(!memcmp(output + i * block_size, media + physical[i] * block_size, block_size));
}

/* Propagate leaf digests through the two synthetic index levels. */
static void
seal_lookup(struct grub_refs_data *d)
{
	unsigned char *t = media + 20 * block_size + 0x54;
	unsigned char *v = t + 0x40 + 16;

	page_ref(v + refs_get16(t + 0x46), 0, 21, 21);
	page_ref(v + 256, 0, 22, 22);
	page_ref(media + 11 * block_size + 0x54 + 0x40 + 64, 0, 20, 20);
	page_ref(media + 12 * block_size + 0x54 + 0x40 + 64, 0, 30, 30);
	t = media + 10 * block_size + 0x54;
	page_ref(t + 0x40 + 32, 0, 11, 11);
	page_ref(t + 0x40 + 256 + 16, 0, 12, 12);
	d->obj_table.block[0] = 10;
	d->obj_table.type = 1;
	d->obj_table.digest = test_crc(0, media + 10 * block_size, block_size);
}

static void
lookup_cases(void)
{
	struct grub_refs_data d = {0}; struct grub_disk disk = {0};
	struct grub_fshelp_node dir = {0}, *found;
	enum grub_fshelp_filetype type;
	unsigned char key[128] = {0}, value[128] = {0}, *t;
	struct grub_refs_ref root; unsigned i, before;
	const char *names[] = {"alpha", "middle", "omega", "ALPHA", "\xE4\xB8\xAD"};

	fixture(3,14,1,2);
	d.disk=&disk; d.header_size=0x50; d.table_min=0x24;
	d.block_size=d.cluster_size=16384; d.chunk_count=1; d.cluster_shift=14;
	d.linear_limit=~(grub_uint64_t)0;
	/* Two object-map leaves; lookup of 0x600 must skip block 12. */
	t=start_table(10,1,2); put64(key+8,0x600); put64(value,11); row(t,0,key,16,value,48);
	put64(value,12); row(t,1,key,0,value,48);
	t=start_table(11,0,1); memset(value,0,sizeof(value)); put64(value+32,20); row(t,0,key,16,value,80);
	t=start_table(12,0,1); put64(key+8,0x700); put64(value+32,30); row(t,0,key,16,value,80);
	/* Empty terminal key routes the last name to block 22. */
	t=start_table(20,1,2); memset(value,0,sizeof(value)); put64(value,21);
	row(t,0,key,name_key(key,"middle"),value,48); put64(value,22); row(t,1,key,0,value,48);
	t=start_table(21,0,3); memset(value,0,sizeof(value));
	put32(key,0x10); row(t,0,key,4,value,96);
	row(t,1,key,name_key(key,"alpha"),value,96); row(t,2,key,name_key(key,"middle"),value,96);
	t=start_table(22,0,2); row(t,0,key,name_key(key,"omega"),value,96);
	name_key(key,"x"); put16(key+4,0x4E2D); row(t,1,key,6,value,96);
	seal_lookup(&d);
	CHECK(grub_refs_find_tree(&d,0x600,&root)==0 && root.block[0]==20 && reads[12]==0);
	CHECK(grub_refs_find_tree(&d,0x700,&root)==0 && root.block[0]==30);
	/* A damaged primary child still allows lookup in the other table. */
	d.obj_backup.block[0] = 11;
	d.obj_backup.type = 1;
	d.obj_backup.digest = test_crc(0, media + 11 * block_size, block_size);
	fail_block = 11;
	fail_read = reads[11] + 1;
	injected = GRUB_ERR_READ_ERROR;
	CHECK(!grub_refs_find_tree(&d, 0x600, &root) && root.block[0] == 20 && !grub_errno);
	fail_read = reads[11] + 1;
	injected = GRUB_ERR_OUT_OF_MEMORY;
	CHECK(grub_refs_find_tree(&d, 0x600, &root) == GRUB_ERR_OUT_OF_MEMORY);
	fail_block = 127;
	grub_errno = 0;
	d.obj_backup.block[0] = 0;
	dir.data=&d; dir.oid=0x600; dir.type=REFS_NODE_DIR;
	for(i=0;i<5;i++)
	{
		before=reads[21]+reads[22]; found=NULL; grub_errno=0;
		CHECK(grub_refs_lookup_file(&dir,names[i],&found,&type)==0 && found && type==GRUB_FSHELP_REG);
		if (i == 3)
			CHECK(reads[21] + reads[22] == before + 3); /* check folded aliases */
		else
			CHECK(reads[21] + reads[22] == before + 1);
		grub_free(found);
	}
	/* A differently ordered separator must not hide a matching leaf. */
	memset(key,0,sizeof(key)); put16(key,0xFFFF); memset(value,0,sizeof(value)); put64(value,21);
	t=media+20*block_size+0x54; row(t,0,key,4,value,48);
	seal_lookup(&d);
	before=reads[21]; found=NULL;
	CHECK(grub_refs_lookup_file(&dir,"omega",&found,&type)==0 && found);
	CHECK(reads[21] == before + 2); /* indexed miss, then enumeration */
	grub_free(found);
	row(t,0,key,name_key(key,"middle"),value,48);
	seal_lookup(&d);
	grub_errno=0;
	CHECK(grub_refs_lookup_file(&dir,"absent",&found,&type)==GRUB_ERR_FILE_NOT_FOUND);
	grub_errno=0; fail_block=22; fail_read=reads[22]+1; injected=GRUB_ERR_READ_ERROR;
	CHECK(grub_refs_lookup_file(&dir,"omega",&found,&type)==GRUB_ERR_READ_ERROR);
	fail_block=127; grub_errno=0; fail_alloc=alloc_count+1;
	CHECK(grub_refs_find_tree(&d,0x600,&root)==GRUB_ERR_OUT_OF_MEMORY);
	fail_alloc=0; grub_errno=0;
	/* Use a volume-defined pair outside ASCII. Neither byte-wise comparison
	   nor replacing an invalid UTF-8 sequence by '?' may match a different file. */
	d.upcase = media + 90 * block_size;
	for (i = 0; i < 65536; i++)
		put16(d.upcase + 2 * i, i >= 'a' && i <= 'z' ? i - 32 : i);
	put16(d.upcase + 2 * 0xE9, 0xC9);
	CHECK(grub_refs_valid_upcase(d.upcase));
	put16(d.upcase + 2 * 0x2024, '.');
	CHECK(!grub_refs_valid_upcase(d.upcase));
	put16(d.upcase + 2 * 0x2024, 0x2024);
	put16(d.upcase + 2 * 0xD800, 0x8800);
	CHECK(!grub_refs_valid_upcase(d.upcase));
	put16(d.upcase + 2 * 0xD800, 0xD800);
	put16(d.upcase + 2 * 0x100, 0xC9);
	CHECK(!grub_refs_valid_upcase(d.upcase));
	put16(d.upcase + 2 * 0x100, 0x100);
	t = start_table(22, 0, 2);
	memset(value, 0, sizeof(value));
	put64(value + 88, 11);
	name_key(key, "x");
	put16(key + 4, 0xE9);
	row(t, 0, key, 6, value, 96);
	put64(value + 88, 22);
	put16(key + 4, 0xD83D);
	put16(key + 6, 0xDE00);
	row(t, 1, key, 8, value, 96);
	seal_lookup(&d);
	found = NULL;
	CHECK(!grub_refs_lookup_file(&dir, "\xC3\x89", &found, &type) && found && found->size == 11);
	grub_free(found);
	found = NULL;
	CHECK(!grub_refs_lookup_file(&dir, "\xF0\x9F\x98\x80", &found, &type) && found && found->size == 22);
	grub_free(found);
	found = NULL;
	CHECK(grub_refs_lookup_file(&dir, "\xED\xA0\x80", &found, &type) == GRUB_ERR_FILE_NOT_FOUND);
	grub_errno = 0;
	put32(media + 21 * block_size + 0x54 + 0x40 + 20 + 0x4C, 2);
	seal_lookup(&d);
	CHECK(grub_refs_lookup_file(&dir, "\xC3\x89", &found, &type) == GRUB_ERR_FILE_NOT_FOUND);
	grub_errno = 0;
	CHECK(!grub_refs_lookup_file(&dir, "\xC3\xA9", &found, &type) && found && found->size == 11);
	grub_free(found);
	found = NULL;
	CHECK(grub_refs_lookup_file(&dir, "ALPHA", &found, &type) == GRUB_ERR_FILE_NOT_FOUND);
	grub_errno = 0;

	/* Distinct case variants always prefer the exact spelling. */
	t = start_table(21, 0, 3);
	put32(key, 0x10);
	row(t, 0, key, 4, value, 96);
	put64(value + 88, 101);
	row(t, 1, key, name_key(key, "ALPHA"), value, 96);
	put64(value + 88, 102);
	row(t, 2, key, name_key(key, "alpha"), value, 96);
	seal_lookup(&d);
	CHECK(!grub_refs_lookup_file(&dir, "alpha", &found, &type) && found && found->size == 102);
	grub_free(found);
	found = NULL;
	CHECK(grub_refs_lookup_file(&dir, "Alpha", &found, &type) == GRUB_ERR_BAD_FS && !found);
	grub_errno = 0;
	/* Signed pages form a path longer than the permitted search depth. */
	for (i = 79; i >= 10; i--)
	{
		t = start_table(i, 1, 1);
		page_ref(value, 0, i + 1, i + 1);
		row(t, 0, key, 0, value, 48);
	}
	d.obj_table.digest = test_crc(0, media + 10 * block_size, block_size);
	CHECK(grub_refs_find_tree(&d,0x600,&root)==GRUB_ERR_BAD_FS);
	grub_errno=0;
}

static void
extent_cases(void)
{
	struct grub_refs_data d={0}; struct grub_disk disk={0};
	struct grub_fshelp_node nd={0}; struct grub_refs_stream st={0}; struct grub_file f={0};
	struct grub_refs_extent ext[64] = {0}; unsigned char expected[129*512], actual[129*512];
	unsigned i, pos, len;
	fixture(3,14,1,2); memset(expected,0,sizeof(expected));
	d.disk=&disk; d.cluster_size=512; d.cluster_shift=9;
	d.linear_limit=~(grub_uint64_t)0; d.bpc_mask=1023;
	nd.sparse=1; st.data=&d; st.node=&nd; st.ext=ext; st.ext_len=64;
	f.data=&st; f.size=st.valid_size=sizeof(expected);
	for(i=0;i<64;i++)
	{
		ext[63-i].vcn=2*i+1; ext[63-i].count=1; ext[63-i].block=1+i;
		memset(media+(1+i)*512,(int)(32+i),512);
		memset(expected+(2*i+1)*512,(int)(32+i),512);
	}
	grub_refs_sort_extents(ext,64,NULL);
	CHECK(grub_refs_read(&f,(char *)actual,sizeof(actual))==sizeof(actual));
	CHECK(memcmp(actual,expected,sizeof(actual))==0);
	for(i=0;i<300;i++)
	{
		pos=(i*7919U)%sizeof(expected); len=1+(i*317U)%2048;
		if(len>sizeof(expected)-pos) len=sizeof(expected)-pos;
		f.offset=pos;
		CHECK(grub_refs_read(&f,(char *)actual,len)==len && memcmp(actual,expected+pos,len)==0);
	}
	f.offset=1024; CHECK(grub_refs_read(&f,(char *)actual,1)==1 && !actual[0]);
	CHECK(st.hole_start==1024 && st.hole_end==1536);
	f.offset=1535; CHECK(grub_refs_read(&f,(char *)actual,2)==2 && !actual[0] && actual[1]==33);
	nd.sparse=0; st.hole_start=st.hole_end=0; f.offset=0; grub_errno=0;
	CHECK(grub_refs_read(&f,(char *)actual,1)==-1 && grub_errno==GRUB_ERR_BAD_FS);
	grub_errno=0;
}

struct refs_map_probe
{
	unsigned n;
	unsigned flags[8];
	grub_uint64_t length[8];
};

static int
capture_map(const struct grub_file_map_extent *e, void *arg)
{
	struct refs_map_probe *m = arg;

	if (m->n == 8)
		return 1;
	m->flags[m->n] = e->flags;
	m->length[m->n++] = e->logical_length;
	return 0;
}

static void
stream_cases(void)
{
	static const unsigned flags[] = { 0x50, 0x40, 0x48, 0x58, 0x60, 0x450 };
	struct grub_disk disk = {0};
	struct grub_device dev = {0};
	struct grub_refs_data d = {0};
	struct grub_fshelp_node nd = {0};
	struct grub_refs_stream st = {0};
	struct grub_file f = {0};
	struct refs_map_probe map = {0};
	unsigned char record[0x3200] = {0}, key[40] = {0}, val[0x190] = {0};
	unsigned char *t = record + 0xA8, *a = val + 0x88, *e;
	unsigned char actual[6 * 4096], expected[6 * 4096] = {0};
	unsigned i, bytes = 0;
	int stopped;

	fixture(3, 14, 1, 2);
	block_size = 4096;
	disk.log_sector_size = 9;
	disk.total_sectors = sizeof(media) / 512;
	dev.disk = d.disk = &disk;
	d.version_major = 3;
	d.version_minor = 14;
	d.cluster_size = block_size;
	d.cluster_shift = 12;
	d.extent_size = 24;
	d.checksum_type = 2;
	d.table_min = 0x24;
	d.linear_limit = 128;
	d.bpc_mask = 0x3FFF;
	st.data = &d;
	st.node = &nd;
	f.fs = &grub_refs_fs;
	f.device = &dev;
	f.data = &st;
	f.size = nd.size = sizeof(actual);
	f.read_hook = count_hook;
	f.read_hook_data = &bytes;

	/* A 3.4 record on a later volume. The last cluster is only partly valid.
	   Stale allocations contain nonzero bytes, even under zero markers. */
	put32(record, 0xA8);
	put32(record + 12, 0x180);
	put32(t, 0x24);
	put32(t + 16, 0x3000);
	put32(t + 20, 1);
	put32(t + 32, 0x3004);
	put32(key, sizeof(val));
	put16(key + 8, 0x80);
	put32(val, 0x88);
	put32(val + 0x28, 1);
	put64(val + 0x3C, f.size);
	put64(val + 0x44, 5 * block_size + 17);
	put32(a, 0x24);
	put32(a + 16, 0xF0);
	put32(a + 20, 6);
	put32(a + 32, 0x108);
	for (i = 0; i < 6; i++)
	{
		unsigned off = 0x28 + 24 * i;

		put32(a + 0xF0 + 4 * i, off);
		e = a + off;
		put64(e, i == 2 ? ~(grub_uint64_t) 0 : i == 4 ? 0 : 8 + i);
		put16(e + 8, flags[i]);
		put16(e + 10, 24);
		put64(e + 12, i);
		put32(e + 20, 1);
		memset(media + (8 + i) * block_size, 0xA0 + i, block_size);
	}
	row(t, 0, key, 14, val, sizeof(val));
	CHECK(!grub_refs_stream_setup(&st, record, sizeof(record)));
	CHECK(st.ext_len == 6 && st.valid_size == 5 * block_size + 17);
	memset(expected, 0xA0, block_size);
	memset(expected + 5 * block_size, 0xA5, 17);
	CHECK(grub_refs_read(&f, (char *) actual, sizeof(actual)) == sizeof(actual));
	CHECK(!memcmp(actual, expected, sizeof(actual)) && bytes == block_size + 17);
	CHECK(!reads[9] && !reads[10] && !reads[11] && !reads[12]);
	f.offset = st.valid_size + 1;
	CHECK(grub_refs_read(&f, (char *) actual, 7) == 7 && !memcmp(actual, expected + f.offset, 7));
	CHECK(bytes == block_size + 17);
	CHECK(!grub_file_map_range(&f, 0, f.size, capture_map, &map, &stopped) && !stopped);
	CHECK(map.n == 5 && map.flags[0] == GRUB_FILE_MAP_DIRECT);
	CHECK(map.flags[1] == (GRUB_FILE_MAP_ZERO | GRUB_FILE_MAP_UNWRITTEN));
	CHECK(map.flags[2] == (GRUB_FILE_MAP_ZERO | GRUB_FILE_MAP_HOLE) && map.length[2] == 3 * block_size);
	CHECK(map.flags[3] == GRUB_FILE_MAP_DIRECT && map.length[3] == 17);
	CHECK(map.flags[4] == GRUB_FILE_MAP_ZERO && map.length[4] == block_size - 17);
	map.n = 0;
	CHECK(!grub_file_map_range(&f, st.valid_size - 1, 4, capture_map, &map, &stopped));
	CHECK(map.n == 2 && map.length[0] == 1 && map.length[1] == 3 && map.flags[1] == GRUB_FILE_MAP_ZERO);
	grub_refs_free_extents(&st);
	st.ext = NULL;
	st.ext_len = st.ext_cap = 0;

	/* Reject ciphertext regardless of which marker survives. */
	put32(record + 72, 0x4000);
	CHECK(grub_refs_stream_setup(&st, record, sizeof(record)) == GRUB_ERR_NOT_IMPLEMENTED_YET);
	put32(record + 72, 0);
	grub_errno = 0;
	put32(val + 0x28, 0x40000001);
	row(t, 0, key, 14, val, sizeof(val));
	CHECK(grub_refs_stream_setup(&st, record, sizeof(record)) == GRUB_ERR_NOT_IMPLEMENTED_YET);
	put32(val + 0x28, 1);
	grub_errno = 0;
	e = a + 0x28;
	put16(e + 8, 0x850);
	row(t, 0, key, 14, val, sizeof(val));
	CHECK(grub_refs_stream_setup(&st, record, sizeof(record)) == GRUB_ERR_NOT_IMPLEMENTED_YET);
	grub_errno = 0;
	put16(e + 8, 0x250);
	row(t, 0, key, 14, val, sizeof(val));
	CHECK(grub_refs_stream_setup(&st, record, sizeof(record)) == GRUB_ERR_NOT_IMPLEMENTED_YET);
	grub_errno = 0;
	put16(e + 8, 0x50);
	put16(e + 10, 23);
	row(t, 0, key, 14, val, sizeof(val));
	CHECK(grub_refs_stream_setup(&st, record, sizeof(record)) == GRUB_ERR_BAD_FS);
	grub_errno = 0;
	put16(e + 10, 24);
	put64(val + 0x44, f.size + 1);
	row(t, 0, key, 14, val, sizeof(val));
	CHECK(grub_refs_stream_setup(&st, record, sizeof(record)) == GRUB_ERR_BAD_FS);
	grub_errno = 0;

	/* Digest bytes extend the row, not the file data. */
	put16(e + 8, 0xD0);
	put16(e + 10, 28);
	CHECK(grub_refs_extent_hook(&d, 0, NULL, 0, e, 28, &st) == 0);
	CHECK(st.ext_len == 1 && !st.ext[0].zero_flags && st.ext[0].count == 1);
	d.cluster_size = 65536;
	d.cluster_shift = 16;
	put16(e + 8, 0x150);
	put16(e + 10, 56);
	CHECK(grub_refs_extent_hook(&d, 0, NULL, 0, e, 56, &st) == 0);
	CHECK(grub_refs_extent_hook(&d, 0, NULL, 0, e, 24, &st) < 0 && grub_errno == GRUB_ERR_BAD_FS);
	grub_errno = 0;
	grub_refs_free_extents(&st);
	st.ext = NULL;
	st.ext_len = st.ext_cap = 0;

	/* The same simple key also occurs on 1.x, whose 48-byte extents
	   have no compact flags. Ensure a partial last block stops at VDL. */
	d.v1 = 1;
	d.extent_size = 32;
	d.cluster_size = block_size = 16384;
	d.cluster_shift = 14;
	d.table_min = 0x1C;
	put32(record + 12, 0x110);
	put32(t + 24, 0x3004);
	put32(a + 20, 1);
	put32(a + 24, 0xF4);
	memset(e, 0, 48);
	put32(e, 48);
	put16(e + 4, 16);
	put16(e + 6, 16);
	put16(e + 10, 16);
	put32(e + 12, 32);
	put64(e + 24, 1);
	put64(e + 32, 6);
	put64(val + 0x3C, 64);
	put64(val + 0x44, 13);
	row(t, 0, key, 14, val, sizeof(val));
	memset(media + 6 * block_size, 0x55, 64);
	f.size = nd.size = 64;
	f.offset = 12;
	bytes = 0;
	CHECK(!grub_refs_stream_setup(&st, record, sizeof(record)));
	CHECK(grub_refs_read(&f, (char *) actual, 4) == 4 && !memcmp(actual, "U\0\0\0", 4));
	CHECK(bytes == 1);
	grub_refs_free_extents(&st);
	st.ext = NULL;
	st.ext_len = st.ext_cap = 0;
	d.v1 = 0;
	d.extent_size = 24;
	d.checksum_type = 2;
	d.table_min = 0x24;

	/* Composite resident data, with a shorter VDL and a logged $EFS key. */
	put32(record + 12, 0x1E0);
	put32(key, 64);
	put16(key + 8, 1);
	put16(key + 10, 0x8000);
	put16(key + 12, 0x80);
	memset(val, 0, 64);
	put32(val + 4, 52);
	put16(val + 8, 12);
	put32(val + 12, 48);
	put64(val + 32, 4);
	put64(val + 40, 2);
	put32(val + 56, 2);
	memcpy(val + 60, "abcd", 4);
	row(t, 0, key, 16, val, 64);
	f.offset = 0;
	f.size = nd.size = 4;
	CHECK(!grub_refs_stream_setup(&st, record, sizeof(record)));
	CHECK(grub_refs_read(&f, (char *) actual, 4) == 4 && !memcmp(actual, "ab\0\0", 4));
	map.n = 0;
	CHECK(!grub_file_map_range(&f, 0, 4, capture_map, &map, &stopped));
	CHECK(map.n == 2 && map.flags[0] == GRUB_FILE_MAP_INLINE && map.length[0] == 2
		&& map.flags[1] == GRUB_FILE_MAP_ZERO && map.length[1] == 2);
	grub_refs_free_extents(&st);
	put16(key + 8, 2);
	put16(key + 12, 0x100);
	put16(key + 14, 5);
	memcpy(key + 16, "$\0E\0F\0S\0", 8);
	row(t, 0, key, 24, val, 64);
	CHECK(grub_refs_stream_setup(&st, record, sizeof(record)) == GRUB_ERR_NOT_IMPLEMENTED_YET);
	grub_errno = 0;
	put32(record + 12, 0x180);
	put16(key + 8, 0xC0);
	put32(key + 10, 0);
	put32(val + 12, REFS_REPARSE_SYMLINK);
	row(t, 0, key, 14, val, 64);
	CHECK(grub_refs_record_is_link(&d, record, sizeof(record)) == 1);
	/* External attribute rows inherit the record schema too. */
	d.header_size = 0x50;
	d.block_size = block_size;
	d.chunk_count = 1;
	row(start_table(18, 0, 1), 0, key, 14, val, 64);
	page_ref(val, 0, 18, 18);
	t[13] = 1;
	row(t, 0, key, 0, val, 48);
	CHECK(grub_refs_record_is_link(&d, record, sizeof(record)) == 1);
	t[13] = 0;
	put32(record + 12, 0x1C0);
	memset(key, 0, sizeof(key));
	put32(key, 40);
	put16(key + 8, 2);
	put16(key + 10, 0x8000);
	put16(key + 12, 0x80);
	put16(key + 14, 0x0E);
	put64(key + 16, 8);
	put64(key + 24, 8);
	put64(key + 32, 1);
	put64(val + 8, 2);
	row(t, 0, key, 40, val, 40);
	CHECK(grub_refs_stream_setup(&st, record, sizeof(record)) == GRUB_ERR_BAD_FS);
	grub_errno = 0;
	put32(record + 12, 0xFFFF);
	CHECK(grub_refs_stream_setup(&st, record, sizeof(record)) == GRUB_ERR_NOT_IMPLEMENTED_YET);
	grub_errno = 0;
}

static void
compression_cases(void)
{
	struct grub_refs_data d={0}; struct grub_refs_map_entry map[2]={{0}};
	struct grub_refs_compression_range ranges[4]={{0}};
	grub_uint16_t ranks[2][2]={{0,8},{0,8}}; grub_uint8_t bitmaps[2]={255,255};
	struct grub_refs_map_entry *entry; grub_uint64_t physical; grub_uint32_t index;
	unsigned i;
	d.cluster_size=4096; d.cluster_shift=12; d.bpc_shift=3; d.bpc_mask=7;
	struct grub_refs_compact compact = { .unit = 4096, .format = REFS_COMPRESSION_LZ4 };
	d.map=map; d.map_len=2; d.compression=ranges; d.compression_len=4;
	for(i=0;i<2;i++) { map[i].id=2-i; map[i].start=128*(i+1)+1; map[i].count=8; map[i].compact_bitmap=&bitmaps[i]; map[i].compact_rank=ranks[i]; }
	grub_refs_sort_map(map,2); d.map_sorted=1;
	CHECK(grub_refs_lookup_map(&d,16+3,&entry,&physical) && entry->id==1 && physical==260);
	CHECK(!grub_refs_lookup_map(&d,48,&entry,&physical));
	map[0].compact=map[1].compact=&compact;
	for(i=0;i<4;i++) { ranges[i].container_id=2-i/2; ranges[i].plain_start=(1-i%2)*16384; ranges[i].plain_size=16384; }
	CHECK(grub_refs_prepare_compression(&d)==0);
	CHECK(grub_refs_find_compression(&d,1,16383,&index)==&ranges[0] && index==0);
	CHECK(grub_refs_find_compression(&d,1,16384,&index)==&ranges[1] && index==1);
	CHECK(!grub_refs_find_compression(&d,1,32768,&index));
	CHECK(grub_refs_container_is_compressed(&d,2) && !grub_refs_container_is_compressed(&d,3));
	ranges[1].plain_start--; CHECK(grub_refs_prepare_compression(&d)==GRUB_ERR_BAD_FS); grub_errno=0;
	ranges[1].plain_start+=2; CHECK(grub_refs_prepare_compression(&d)==GRUB_ERR_BAD_FS); grub_errno=0;
	ranges[1].plain_start--; map[0].compact_bitmap=NULL;
	CHECK(grub_refs_prepare_compression(&d)==GRUB_ERR_BAD_FS); grub_errno=0;
	map[0].compact_bitmap=&bitmaps[0]; compact.unit=123;
	CHECK(grub_refs_prepare_compression(&d)==GRUB_ERR_BAD_FS); grub_errno=0;
}

static void
map_growth_case(void)
{
	struct grub_refs_data d={0};
	unsigned char key[16]={0}, value[0x70]={0};
	unsigned i;

	d.volume_blocks = 20000;
	d.bpc_mask = 7;
	put32(value+0x4C,1);
	put64(key+8,1ULL<<32);
	put64(value+sizeof(value)-8,8);
	for(i=0;i<1000;i++)
	{
		put64(key,1001-i); put64(value,1001-i);
		put64(value+sizeof(value)-16,(1001-i)*16);
		CHECK(grub_refs_map_hook(&d,0,key,sizeof(key),value,sizeof(value),NULL)==0);
	}
	CHECK(d.map_len==1000 && d.map_cap>=1000 && d.map_cap<=2048);
	grub_refs_sort_map(d.map,d.map_len);
	d.map_sorted=1;
	for(i=2;i<=1001;i++)
	{
		struct grub_refs_map_entry *entry=grub_refs_find_map(&d,i);
		CHECK(entry && entry->start==(grub_uint64_t)i*16);
	}
	grub_refs_reset_checkpoint(&d);
	CHECK(!d.map && !d.map_len && !d.map_cap && !d.map_sorted);
}

/* An insertion-sort oracle checks keys; record tags check payload preservation. */
static void
sort_cases(void)
{
	struct grub_refs_map_entry map[130], original_map[130];
	struct grub_refs_compression_range ranges[130], original_ranges[130];
	grub_uint64_t ids[130], containers[130], starts[130];
	unsigned char seen_map[130], seen_ranges[130];
	unsigned n, pattern, i, j;

	grub_refs_sort_map(NULL, 0);
	grub_refs_sort_compression(NULL, 0);
	for (n = 0; n <= 130; n++)
		for (pattern = 0; pattern < 5; pattern++)
		{
			memset(map, 0, sizeof(map));
			memset(ranges, 0, sizeof(ranges));
			memset(seen_map, 0, sizeof(seen_map));
			memset(seen_ranges, 0, sizeof(seen_ranges));
			for (i = 0; i < n; i++)
			{
				grub_uint64_t key = pattern == 0 ? i : pattern == 1 ? n - i :
					pattern == 2 ? i % 3 : pattern == 3 ? ~(grub_uint64_t) 0 :
					((grub_uint64_t) i * 2654435761U) ^ (~(grub_uint64_t) 0 - i);
				map[i].id = ids[i] = key;
				map[i].start = i;
				map[i].count = 1000 + i;
				map[i].compact_bitmap = &seen_map[i];
				ranges[i].container_id = containers[i] = key;
				ranges[i].plain_start = starts[i] = pattern == 2 ? n - i : key;
				ranges[i].stored_start = i;
				ranges[i].stored_size = 2000 + i;
				ranges[i].ends = &ranges[i].unit_count;
			}
			memcpy(original_map, map, sizeof(map));
			memcpy(original_ranges, ranges, sizeof(ranges));
			for (i = 1; i < n; i++)
			{
				grub_uint64_t id = ids[i], container = containers[i], start = starts[i];
				for (j = i; j && ids[j - 1] > id; j--)
					ids[j] = ids[j - 1];
				ids[j] = id;
				for (j = i; j && (containers[j - 1] > container ||
					(containers[j - 1] == container && starts[j - 1] > start)); j--)
				{
					containers[j] = containers[j - 1];
					starts[j] = starts[j - 1];
				}
				containers[j] = container;
				starts[j] = start;
			}
			grub_refs_sort_map(map, n);
			grub_refs_sort_compression(ranges, n);
			for (i = 0; i < n; i++)
			{
				unsigned m = (unsigned) map[i].start, r = (unsigned) ranges[i].stored_start;
				CHECK(map[i].id == ids[i]);
				CHECK(ranges[i].container_id == containers[i] && ranges[i].plain_start == starts[i]);
				CHECK(m < n && !seen_map[m] && memcmp(&map[i], &original_map[m], sizeof(map[i])) == 0);
				CHECK(r < n && !seen_ranges[r] && memcmp(&ranges[i], &original_ranges[r], sizeof(ranges[i])) == 0);
				if (m < n) seen_map[m] = 1;
				if (r < n) seen_ranges[r] = 1;
			}
		}
}

static void
recovery_cases(void)
{
	unsigned char *p;

	fixture(3, 14, 1, 2);
	media[0x38] ^= 1;
	CHECK(mount_case("bad VBR checksum", 0, GRUB_ERR_BAD_FS));

	fixture(3, 14, 1, 2);
	p = media + 125 * block_size;
	memcpy(p, media + 30 * block_size, block_size);
	put64(p + 0x20, 125);
	seal_fixed(125, 0, 0);
	media[31 * block_size - 1] ^= 1;
	CHECK(mount_case("third SUPB", 64, 0));
	CHECK(reads[126] && reads[125]);

	fixture(3, 11, 1, 2);
	p = media + 44 * block_size;
	put32(p + 0x98, 51);
	seal_fixed(44, 0, 1);
	CHECK(mount_case("short indirect list", 60, 0));
	put32(p + 0x98, 52);
	put32(p + 0x94, block_size - 4);
	seal_fixed(44, 0, 1);
	CHECK(mount_case("indirect list outside CHKP", 60, 0));

	fixture(3, 12, 1, 2);
	media[45 * block_size - 1] ^= 1;
	CHECK(mount_case("bad CHKP checksum", 60, 0));

	fixture(3, 14, 1, 2);
	p = media + 44 * block_size;
	mock_container(51, 0xC);
	put32(p + 0x100 + 8 * 4, 0x240);
	page_ref(p + 0x240, 0, 51, 51);
	seal_fixed(44, 0, 1);
	media[51 * block_size - 1] ^= 1;
	CHECK(mount_case("backup container table", 64, 0));
	CHECK(reads[51] && !reads[60]);

	node(66, "MSB+", 4, 0);
	put64(media + 66 * block_size + 0x20, 16384 + 66);
	put32(p + 0x100 + 5 * 4, 0x280);
	page_ref(p + 0x280, 0, 16384 + 66, 66);
	seal_fixed(44, 0, 1);
	media[65 * block_size - 1] ^= 1;
	CHECK(mount_case("backup object table", 66, 0));
	put32(media + 64 * block_size + 0x5C, 0xE0C0);
	page_ref(p + 0x180, 0, 16384 + 64, 64);
	seal_fixed(44, 0, 1);
	CHECK(mount_case("wrong primary schema", 66, 0));
	media[67 * block_size - 1] ^= 1;
	CHECK(mount_case("both object tables damaged", 0, GRUB_ERR_BAD_FS));
	grub_errno = GRUB_ERR_NONE;
}

static int
capture_pieces(const struct grub_file_map_extent *e, void *arg)
{
	unsigned *calls = arg;

	CHECK(e->storage_count == 2 && e->decoded_length == 8192);
	if (e->storage_count == 2)
	{
		CHECK(e->storage[0].offset == 10 * 4096 && e->storage[0].length == 4096);
		CHECK(e->storage[1].offset == 22 * 4096 && e->storage[1].length == 4096);
	}
	CHECK(e->decoded_offset == (*calls)++ * 4096);
	return 0;
}

static void
backing_cases(void)
{
	struct grub_disk disk = { .log_sector_size = 9, .total_sectors = 128 * 8 };
	struct grub_device dev = { .disk = &disk };
	struct grub_refs_data d = { .disk = &disk, .cluster_size = 4096, .cluster_shift = 12,
		.bpc_mask = 7, .bpc_shift = 3, .volume_blocks = 128 };
	struct grub_refs_extent ext = { .block = 64, .count = 2 };
	struct grub_refs_stream st = { .data = &d, .ext = &ext, .ext_len = 1, .valid_size = 8192 };
	struct grub_file f = { .device = &dev, .fs = &grub_refs_fs, .size = 8192, .data = &st };
	unsigned char key[16] = {0}, v[0x70] = {0}, expected[8192];
	char actual[8192];
	unsigned i, calls = 0;
	int stopped;

	fixture(3, 14, 1, 2);
	block_size = 4096;
	put32(v + 0x4C, 1);
	put64(v + 0x68, 4);
	for (i = 2; i <= 3; i++)
	{
		put64(key, i);
		put64(v, i);
		put64(v + 0x60, i == 2 ? 9 : 21);
		CHECK(!grub_refs_map_hook(&d, 0, key, 16, v, sizeof(v), NULL));
	}
	CHECK(grub_refs_valid_run(&d, 33, 3) && !grub_refs_valid_run(&d, 33, 4));
	CHECK(!grub_refs_valid_run(&d, 36, 1) && !grub_refs_valid_run(&d, 40, 1));
	put64(key, 4);
	put64(v, 4);
	put32(v + 0x14, 0xA);
	put16(v + 0x30, 1);
	put32(v + 0x34, 8192);
	put16(v + 0x3A, 1);
	put16(v + 0x44, 2);
	put32(v + 0x4C, 2);
	put64(v + 0x50, 33);
	put64(v + 0x58, 1);
	put64(v + 0x60, 49);
	put64(v + 0x68, 1);
	CHECK(!grub_refs_map_hook(&d, 0, key, 16, v, sizeof(v), NULL));
	d.map_sorted = 1;
	d.map[2].compact->part[0].count = 4;
	CHECK(grub_refs_resolve_backing(&d) == GRUB_ERR_BAD_FS);
	grub_errno = GRUB_ERR_NONE;
	d.map[2].compact->part[0].count = 1;
	CHECK(!grub_refs_resolve_backing(&d));

	memset(v, 0, sizeof(v));
	put32(key + 12, 3);
	memcpy(v, key, 16);
	v[0x10] = 1;
	put64(v + 0x18, 64);
	put64(v + 0x20, 8);
	v[0x28] = 0x30;
	v[0x30] = 3;
	CHECK(!grub_refs_compression_hook(&d, 0, key, 16, v, sizeof(v), NULL));
	memset(expected, 0x54, 4096);
	memset(expected + 4096, 0x37, 4096);
	memcpy(media + 10 * 4096, expected, 4096);
	memcpy(media + 22 * 4096, expected + 4096, 4096);
	memset(v, 0, sizeof(v));
	put32(key + 12, 7);
	memcpy(v, key, 16);
	put64(v + 0x18, 8192);
	put64(v + 0x28, 8192);
	put32(v + 0x30, 2);
	put32(v + 0x34, 1);
	put32(v + 0x38, 0x40);
	put16(v + 0x3C, 2);
	put32(v + 0x40, 8192);
	put64(v + 0x44, test_crc(1, expected, sizeof(expected)));
	CHECK(grub_refs_compression_hook(&d, 0, key, 16, v, 0x4B, NULL) < 0);
	grub_errno = GRUB_ERR_NONE;
	CHECK(!grub_refs_compression_hook(&d, 0, key, 16, v, 0x4C, NULL));
	CHECK(!grub_refs_prepare_compression(&d));
	d.plain_buf = grub_malloc(8192);
	d.compressed_buf = grub_malloc(8192);
	CHECK(!grub_refs_read_data(&d, 64, 0, 8192, actual, NULL, NULL));
	CHECK(!memcmp(actual, expected, sizeof(actual)));
	CHECK(!grub_file_map_range(&f, 0, 8192, capture_pieces, &calls, &stopped));
	CHECK(!stopped && calls == 2);
	d.cache_valid = 0;
	media[23 * 4096 - 1] ^= 1;
	CHECK(grub_refs_read_data(&d, 64, 0, 1, actual, NULL, NULL) == GRUB_ERR_BAD_COMPRESSED_DATA);
	CHECK(!d.cache_valid);
	grub_errno = GRUB_ERR_NONE;
	grub_refs_reset_checkpoint(&d);
}

static void
integrity_cases(void)
{
	struct grub_disk disk = { .log_sector_size = 9 };
	struct grub_refs_data d = { .disk = &disk, .checksum_type = 2, .extent_size = 24, .linear_limit = 16 };
	unsigned wide, bytes;
	unsigned char row_data[56] = {0};
	char out[6];

	CHECK(grub_refs_checksum(1, (const unsigned char *) "123456789", 9) == 0xE3069283);
	CHECK(grub_refs_checksum(2, (const unsigned char *) "123456789", 9) == 0xAE8B14860A799888ULL);
	for (wide = 0; wide < 2; wide++)
	{
		struct grub_refs_stream st = { .data = &d };
		struct grub_file f = { .data = &st, .read_hook = count_hook, .read_hook_data = &bytes };
		unsigned unit = wide ? 16384 : 4096;
		unsigned n = wide ? 4 : 2;
		unsigned i;
		unsigned char *src;

		fixture(3, 14, 1, 2);
		d.cluster_shift = wide ? 16 : 12;
		d.cluster_size = block_size = 1U << d.cluster_shift;
		d.bpc_mask = 15;
		src = media + block_size;
		bytes = 0;
		put64(row_data, 1);
		put16(row_data + 8, wide ? 0x150 : 0xD0);
		put32(row_data + 20, wide ? 1 : 2);
		for (i = 0; i < n; i++)
		{
			memset(src + i * unit, 0x31 + i, unit);
			if (wide)
				put64(row_data + 24 + 8 * i, test_crc(1, src + i * unit, unit));
			else
				put32(row_data + 24 + 4 * i, test_crc(0, src + i * unit, unit));
		}
		CHECK(!grub_refs_extent_hook(&d, 0, NULL, 0, row_data, wide ? 56 : 32, &st));
		memset(row_data + 24, 0, 32);
		CHECK(!grub_refs_read_verified(&f, st.ext, unit - 3, sizeof(out), out));
		CHECK(bytes == 6 && !memcmp(out, "111222", 6));
		src[(n - 1) * unit] ^= 1;
		out[0] = '?';
		CHECK(grub_refs_read_verified(&f, st.ext, n * unit - 1, 1, out) == GRUB_ERR_READ_ERROR);
		CHECK(bytes == 6 && out[0] == '?');
		grub_errno = GRUB_ERR_NONE;
		grub_refs_free_extents(&st);
	}
}

static void
layer_key(unsigned char *key, unsigned elem, unsigned parent, unsigned total, unsigned off)
{
	memset(key, 0, 40);
	put32(key, total);
	put32(key + 4, off);
	put16(key + 8, 2);
	put16(key + 10, 0x8000);
	put16(key + 12, 0x80);
	put16(key + 14, 0xE);
	put64(key + 16, elem);
	put64(key + 24, parent);
	put64(key + 32, elem == 8);
}

static void
layer_value(unsigned char *v, unsigned vcn, unsigned block, unsigned count, unsigned flags)
{
	unsigned char *t = v + 0x58, *e = t + 40;
	unsigned i;

	memset(v, 0, 192);
	put32(v, 0x58);
	put32(v + 12, 0x200);
	put32(v + 0x2C, 0x28);
	put64(v + 0x38, 6 * 4096);
	put64(v + 0x40, 6 * 4096);
	put32(v + 0x50, 1);
	put32(t, 0x24);
	put32(t + 16, 96);
	put32(t + 20, 1);
	put32(t + 32, 100);
	put32(t + 96, 40);
	put64(e, block);
	put16(e + 8, flags);
	put16(e + 10, 24);
	put64(e + 12, vcn);
	put32(e + 20, count);
	if (flags == 0xD0)
	{
		put16(e + 10, 24 + count * 4);
		for (i = 0; i < count; i++)
			put32(e + 24 + i * 4, test_crc(0, media + (block + i) * 4096, 4096));
	}
}

static void
layer_cases(void)
{
	struct grub_disk disk = { .log_sector_size = 9, .total_sectors = 128 * 8 };
	struct grub_device dev = { .disk = &disk };
	struct grub_refs_data d = { .disk = &disk, .cluster_size = 4096, .cluster_shift = 12,
		.bpc_mask = 127, .linear_limit = 128, .checksum_type = 2, .extent_size = 24, .table_min = 0x24 };
	struct grub_fshelp_node nd = { .size = 6 * 4096 };
	struct grub_refs_stream st = { .data = &d, .node = &nd };
	struct grub_file f = { .device = &dev, .fs = &grub_refs_fs, .size = 6 * 4096, .data = &st };
	struct refs_map_probe map = { 0 };
	unsigned char rec[0x3200] = { 0 }, key[40], val[192], hdr[40] = { 0 }, *t = rec + 0xA8;
	unsigned char expected[6 * 4096] = { 0 }, buf[6 * 4096];
	unsigned i;
	int stopped;

	fixture(3, 14, 1, 2);
	block_size = 4096;
	for (i = 0; i < 6; i++)
		memset(media + (20 + i) * 4096, 'A' + i, 4096);
	memset(media + 31 * 4096, 'X', 4096);
	put32(rec, 0xA8);
	put32(rec + 12, 0x1E0);
	put32(t, 0x24);
	put32(t + 16, 0x3000);
	put32(t + 20, 5);
	put32(t + 32, 0x3014);

	/* The parent tombstone hides BCD. The live weak copy replaces C.
	   The surviving tail must use the fifth and sixth CRCs of the base. */
	layer_value(val, 0, 20, 6, 0xD0);
	layer_key(key, 0x1001, 8, sizeof(val), 61);
	row(t, 0, key, 40, val + 61, sizeof(val) - 61);
	put32(key + 4, 0);
	row(t, 3, key, 40, val, 61);
	layer_key(key, 8, 8, 40, 0);
	put64(hdr + 8, 3);
	row(t, 1, key, 40, hdr, 40);
	layer_key(key, 0x1002, 0x1001, sizeof(val), 0);
	layer_value(val, 1, 21, 3, 0x58);
	row(t, 4, key, 40, val, sizeof(val));
	layer_key(key, 0x1000, 0x1002, sizeof(val), 0);
	layer_value(val, 2, 31, 1, 0x450);
	row(t, 2, key, 40, val, sizeof(val));
	CHECK(!grub_refs_stream_setup(&st, rec, sizeof(rec)));
	CHECK(st.ext_len == 5 && st.ext[4].block == 24 && st.ext[4].count == 2);
	memcpy(expected, media + 20 * 4096, 4096);
	memcpy(expected + 8192, media + 31 * 4096, 4096);
	memcpy(expected + 16384, media + 24 * 4096, 8192);
	CHECK(grub_refs_read(&f, (char *) buf, sizeof(buf)) == sizeof(buf));
	CHECK(!memcmp(buf, expected, sizeof(buf)) && !reads[21] && !reads[22] && !reads[23]);
	f.offset = 8190;
	CHECK(grub_refs_read(&f, (char *) buf, 4100) == 4100 && !memcmp(buf, expected + f.offset, 4100));
	CHECK(!grub_file_map_range(&f, 0, f.size, capture_map, &map, &stopped));
	CHECK(!stopped && map.n == 5 && map.flags[1] == (GRUB_FILE_MAP_ZERO | GRUB_FILE_MAP_HOLE)
		&& map.flags[2] == GRUB_FILE_MAP_DIRECT && map.flags[3] == map.flags[1] && map.length[4] == 8192);
	media[24 * 4096] ^= 1;
	f.offset = 4 * 4096 + 2;
	CHECK(grub_refs_read(&f, (char *) buf, 1) < 0 && grub_errno == GRUB_ERR_READ_ERROR);
	grub_refs_free_extents(&st);

	for (i = 0; i < 6; i++)
	{
		unsigned char *part = t + 0x40 + 16, *live = part + 512;
		struct grub_refs_stream bad = { .data = &d, .node = &nd };

		put32(part, i == 0 ? 193 : 192);
		put32(part + 4, i == 1 ? 60 : i == 2 ? 62 : 61);
		put64(live + 24, i == 3 ? 0x1000 : i == 4 ? 0x2222 : 0x1002);
		put64(part + 256 + 40 + 8, i == 5 ? 4 : 3);
		grub_errno = GRUB_ERR_NONE;
		CHECK(grub_refs_stream_setup(&bad, rec, sizeof(rec)) == GRUB_ERR_BAD_FS);
		grub_refs_free_extents(&bad);
	}
	grub_errno = GRUB_ERR_NONE;
}

static void
fragment_cases(void)
{
	struct grub_refs_data d = { .header_size = 0x50, .table_min = 0x24, .chunk_count = 1,
		.block_size = 16384, .cluster_size = 16384, .cluster_shift = 14, .linear_limit = 128 };
	struct grub_disk disk = { 0 };
	struct grub_fshelp_node nd = { .size = 4 };
	struct grub_refs_stream st = { .data = &d, .node = &nd };
	struct grub_file f = { .data = &st, .size = 4 };
	unsigned char rec[0x3200] = { 0 }, *t = rec + 0xA8, *leaf;
	unsigned char key[16] = { 0 }, v[64] = { 0 }, ref[48];
	char buf[4];

	fixture(3, 14, 1, 2);
	d.disk = &disk;
	put32(rec, 0xA8);
	put32(rec + 12, 0x1E0);
	put32(t, 0x24);
	t[13] = 1;
	put32(t + 16, 0x3000);
	put32(t + 20, 2);
	put32(t + 32, 0x3008);
	put32(key, 64);
	put16(key + 8, 1);
	put16(key + 10, 0x8000);
	put16(key + 12, 0x80);
	put32(v + 4, 52);
	put16(v + 8, 12);
	put32(v + 12, 48);
	put64(v + 32, 4);
	put64(v + 40, 4);
	memcpy(v + 60, "data", 4);
	leaf = start_table(17, 0, 1);
	row(leaf, 0, key, 16, v, 62);
	page_ref(ref, 0, 17, 17);
	row(t, 0, key, 0, ref, 48);
	leaf = start_table(18, 0, 1);
	put32(key + 4, 62);
	row(leaf, 0, key, 16, v + 62, 2);
	page_ref(ref, 0, 18, 18);
	row(t, 1, key, 0, ref, 48);
	CHECK(!grub_refs_stream_setup(&st, rec, sizeof(rec)));
	memset(media + 17 * block_size, 0, 2 * block_size);
	CHECK(grub_refs_read(&f, buf, 4) == 4 && !memcmp(buf, "data", 4));
	grub_refs_free_extents(&st);
}

int main(void)
{
	int old=refs_review_main();
	recovery_cases(); backing_cases(); integrity_cases();
	layer_cases(); fragment_cases();
	metadata_node_cases();
	lookup_cases(); extent_cases(); stream_cases(); compression_cases(); map_growth_case(); sort_cases();
	printf("%s %u ReFS checks (%u new failures)\n", old || failures ? "FAIL":"PASS",checks,failures);
	return old || failures ? 1 : 0;
}
