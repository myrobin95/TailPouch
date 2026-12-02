#pragma once

/* Protocol diagnostics are reported by the Windows caller without raw payloads. */
#define ESP_LOGI(tag, ...) ((void)(tag))
#define ESP_LOGD(tag, ...) ((void)(tag))
#define ESP_LOGW(tag, ...) ((void)(tag))
#define ESP_LOGE(tag, ...) ((void)(tag))
#define ESP_LOGV(tag, ...) ((void)(tag))
