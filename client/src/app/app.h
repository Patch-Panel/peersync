#pragma once

namespace app {

// Thinnest possible entry: parse argv, dispatch to command handlers, return
// the exit code.
int run(int argc, char** argv);

}  // namespace app