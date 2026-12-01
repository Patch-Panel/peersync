#include <cstdio>

#include "app/app.h"

int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    return app::run(argc, argv);
}