// SPDX-License-Identifier: GPL-3.0-or-later
/* Shannon entropy of the selected logical byte stream. */
#define RP_BUILD_PLUGIN
#include <rover_plugin.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

#define CHUNK (1024u * 1024u)
#define PROGRESS_STEP (16u * CHUNK)
#define NAME "Entropy Inspector"
#define VERSION "1.0.0"

struct labels
{
	const char *locale;
	const char *bytes;
	const char *entropy;
	const char *empty;
	const char *incomplete;
};

static const struct labels translations[] = {
	{ "en-US", "Bytes read", "Shannon entropy (bits/byte)", "No data", "Incomplete read: file size changed or unexpected EOF." },
	{ "zh-CN", "已读取字节数", "香农熵（比特/字节）", "无数据", "读取不完整，文件大小已变化或提前到达文件末尾。" },
	{ "zh-TW", "已讀取位元組數", "夏農熵（位元/位元組）", "無資料", "讀取不完整，檔案大小已變更或提前到達檔案結尾。" },
	{ "ja-JP", "読み取ったバイト数", "シャノンエントロピー（ビット/バイト）", "データなし", "読み取ったバイト数がファイルサイズと一致しません。" },
	{ "ko-KR", "읽은 바이트 수", "섀넌 엔트로피(비트/바이트)", "데이터 없음", "읽은 바이트 수와 파일 크기가 다릅니다." },
	{ "fr-FR", "Octets lus", "Entropie de Shannon (bits/octet)", "Aucune donnée", "Le nombre d’octets lus diffère de la taille du fichier." },
	{ "es-ES", "Bytes leídos", "Entropía de Shannon (bits/byte)", "Sin datos", "Los bytes leídos no coinciden con el tamaño del archivo." },
	{ "pt-BR", "Bytes lidos", "Entropia de Shannon (bits/byte)", "Sem dados", "O total lido difere do tamanho do arquivo." },
	{ "ru-RU", "Прочитано байт", "Энтропия Шеннона (бит/байт)", "Нет данных", "Число прочитанных байт не совпадает с размером файла." },
	{ "ar-SA", "البايتات المقروءة", "إنتروبيا شانون (بت/بايت)", "لا توجد بيانات", "عدد البايتات المقروءة لا يطابق حجم الملف." }
};

struct rp_module_impl
{
	const rp_host_api *host;
	const struct labels *labels;
};

static double
shannon (const uint64_t counts[256], uint64_t total)
{
	double bits = 0;

	for (unsigned i = 0; i < 256; ++i)
		if (counts[i])
		{
			double p = (double) counts[i] / (double) total;
			bits -= p * log2 (p);
		}
	/* Roundoff at the uniform distribution cannot increase the maximum. */
	return bits > 8.0 ? 8.0 : bits;
}

static rp_status RP_CALL
inspect (rp_module module, const char *id, rp_job job, rp_stream stream, rp_report report)
{
	const rp_stream_api *s = module->host->streams;
	const rp_job_api *jobs = module->host->jobs;
	const rp_report_api *r = module->host->reports;
	const struct labels *labels = module->labels;
	rp_stream_info info = { .struct_size = sizeof (info), .abi_version = RP_ABI_1_0 };
	rp_value value = { .struct_size = sizeof (value), .abi_version = RP_ABI_1_0 };
	uint64_t counts[256] = { 0 };
	uint64_t total = 0, reported = 0;
	uint8_t *buffer = NULL;
	uint32_t block;
	rp_status status = RP_E_UNSUPPORTED;

	if (strcmp (id, "file") || !s || !r)
		goto fail;
	status = s->get_info (stream, &info);
	if (status)
		goto fail;
	if (info.struct_size < RP_END (rp_stream_info, max_read)
		|| info.abi_version != RP_ABI_1_0 || !info.max_read || !info.name)
	{
		status = RP_E_ABI;
		goto fail;
	}
	block = info.max_read < CHUNK ? info.max_read : CHUNK;
	buffer = malloc (block);
	if (!buffer)
	{
		status = RP_E_NOMEM;
		goto fail;
	}
	jobs->progress (job, 0, info.size);
	for (;;)
	{
		uint32_t got = 0, want = block;

		if (jobs->cancelled (job))
		{
			status = RP_E_CANCELLED;
			goto fail;
		}
		if (UINT64_MAX - total < want)
			want = (uint32_t) (UINT64_MAX - total);
		if (!want)
		{
			status = RP_E_LIMIT;
			goto fail;
		}
		status = s->read_at (stream, job, total, buffer, want, &got);
		if (status)
			goto fail;
		if (got > want)
		{
			status = RP_E_INVALID;
			goto fail;
		}
		/* Only a successful zero-byte response ends the scan. */
		if (!got)
			break;
		for (uint32_t i = 0; i < got; ++i)
			++counts[buffer[i]];
		total += got;
		if (total > info.size)
			break;
		if (total - reported >= PROGRESS_STEP)
		{
			jobs->progress (job, total, info.size);
			reported = total;
		}
	}
	if (jobs->cancelled (job))
	{
		status = RP_E_CANCELLED;
		goto fail;
	}
	if (info.size != RP_UNKNOWN && total != info.size)
	{
		jobs->error (job, labels->incomplete);
		status = RP_E_IO;
		goto fail;
	}

	if (reported != total)
		jobs->progress (job, total, info.size);

	/* Publish only after verifying the entire stream. */
	status = r->begin_group (report, info.name);
	if (status)
		goto fail;
	value.type = RP_SIZE;
	value.as.u64 = total;
	status = r->field (report, labels->bytes, &value);
	if (status)
		goto fail;
	if (total)
	{
		value.type = RP_F64;
		value.as.f64 = shannon (counts, total);
	}
	else
	{
		value.type = RP_TEXT;
		value.as.text = labels->empty;
	}
	status = r->field (report, labels->entropy, &value);
	if (status)
		goto fail;
	status = r->end_group (report);
fail:
	free (buffer);
	return status;
}

static const rp_inspector_api inspector = { sizeof (inspector), RP_ABI_1_0, inspect };
static const rp_handler handler = {
	.struct_size = sizeof (handler), .abi_version = RP_ABI_1_0,
	.id = "file", .name = NAME, .kind = RP_INSPECTOR, .inspector = &inspector
};

static rp_status RP_CALL
get_handler (rp_module module, uint32_t index, const rp_handler **out)
{
	(void) module;
	if (index || !out)
		return RP_E_INVALID;
	*out = &handler;
	return RP_OK;
}

static void RP_CALL
shutdown_plugin (rp_module module)
{
	free (module);
}

#define COMPATIBLE(p, type, last) ((p) && (p)->struct_size >= RP_END (type, last) \
	&& ((p)->abi_version >> 16) == 1)

RP_EXPORT rp_status RP_CALL
rover_plugin_init (uint32_t abi, const rp_host_api *host, rp_plugin_api *out)
{
	rp_module module;
	rp_status status = RP_E_ABI;

	if ((abi >> 16) != 1 || !COMPATIBLE (host, rp_host_api, devices)
		|| !COMPATIBLE (out, rp_plugin_api, shutdown)
		|| !COMPATIBLE (host->jobs, rp_job_api, error)
		|| !host->jobs->cancelled || !host->jobs->progress || !host->jobs->error)
		goto fail;
	/* Optional tables can be absent during descriptor enumeration. */
	if (host->streams && (!COMPATIBLE (host->streams, rp_stream_api, release)
		|| !host->streams->get_info || !host->streams->read_at))
		goto fail;
	if (host->reports && (!COMPATIBLE (host->reports, rp_report_api, end_table)
		|| !host->reports->begin_group || !host->reports->field || !host->reports->end_group))
		goto fail;

	module = malloc (sizeof (*module));
	if (!module)
	{
		status = RP_E_NOMEM;
		goto fail;
	}
	module->host = host;
	module->labels = translations;
	for (size_t i = 0; host->locale && i < sizeof (translations) / sizeof (translations[0]); ++i)
		if (strcmp (host->locale, translations[i].locale) == 0)
			module->labels = &translations[i];
	out->struct_size = RP_END (rp_plugin_api, shutdown);
	out->abi_version = RP_ABI_1_0;
	out->id = "org.fsrover.entropy";
	out->name = NAME;
	out->version = VERSION;
	out->author = "FsRover";
	out->description = "Shannon entropy of the complete logical byte stream";
	out->capabilities = RP_CAP_INSPECTOR;
	out->module = module;
	out->handler_count = 1;
	out->get_handler = get_handler;
	out->shutdown = shutdown_plugin;
	return RP_OK;
fail:
	return status;
}
