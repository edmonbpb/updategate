// Scratch DPI hit-test harness for the integrated app window. Not part of the
// repository: it includes the product source and drives the real layout()/hit_test()
// at four display scales, converting the physical point a mouse click would carry
// into the logical coordinates the UI uses.
#include <cstdio>
#include "ug_app_unit.h"

static int run_scale(float scale) {
    g_scale = scale;
    const float w = 720.0f;
    const float h = 660.0f;
    ui::geometry geo = ui::layout(w, h);
    struct probe { const RectF* r; const char* name; };
    const probe probes[6] = {{&geo.block, "block"},   {&geo.allow, "allow"}, {&geo.guard_btn, "guard"},
                             {&geo.login, "login"},   {&geo.copy, "copy"},   {&geo.open_log, "log"}};
    int failures = 0;
    for (int i = 0; i < 6; i++) {
        const int want = ui::k_focus_ids[i];
        float px = (probes[i].r->X + probes[i].r->Width / 2) * scale;
        float py = (probes[i].r->Y + probes[i].r->Height / 2) * scale;
        int got = ui::hit_test(geo, px / scale, py / scale);
        std::printf("scale=%.2f %-5s center logical=(%.1f,%.1f) physical=(%.1f,%.1f) -> %d %s\n", scale,
                    probes[i].name, probes[i].r->X + probes[i].r->Width / 2,
                    probes[i].r->Y + probes[i].r->Height / 2, px, py, got, got == want ? "OK" : "FAIL");
        if (got != want) failures++;
        px = probes[i].r->X * scale + 1.0f;
        py = probes[i].r->Y * scale + 1.0f;
        got = ui::hit_test(geo, px / scale, py / scale);
        if (got != want) {
            std::printf("scale=%.2f %-5s top-left+1px physical=(%.1f,%.1f) -> %d FAIL\n", scale, probes[i].name, px,
                        py, got);
            failures++;
        }
    }
    return failures;
}

int main() {
    int failures = 0;
    for (float s : {1.0f, 1.25f, 1.5f, 2.0f}) failures += run_scale(s);
    std::printf("app hit-test checks: %d, failures: %d\n", 4 * 6 * 2, failures);
    return failures ? 1 : 0;
}
