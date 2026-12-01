add_library(peer_sync_lib
    src/util/sha256.cpp
    src/net/socket.cpp
    src/protocol/message.cpp
    src/crypto/identity.cpp
    src/crypto/peers.cpp
    src/crypto/stream.cpp
    src/crypto/handshake.cpp
    src/store/db.cpp
    src/watcher/watcher.cpp
    src/transfer/transfer.cpp
    src/sync/plan.cpp
    src/sync/engine.cpp
    src/rendezvous/client.cpp
    src/app/config.cpp
)

target_include_directories(peer_sync_lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
find_package(Threads REQUIRED)
target_link_libraries(peer_sync_lib PUBLIC Threads::Threads)
target_link_libraries(peer_sync_lib PUBLIC sodium sqlite3)

set(CMAKE_POSITION_INDEPENDENT_CODE ON)

add_executable(peersync src/main.cpp src/app/app.cpp)
target_link_libraries(peersync PRIVATE peer_sync_lib)

if(PEERSYNC_TESTS)
    add_executable(peersync_tests
        tests/test_common.h
        tests/test_sha256.cpp
        tests/test_message.cpp
        tests/test_handshake.cpp
        tests/test_store.cpp
        tests/test_transfer.cpp
        tests/test_connect.cpp
    )
    target_link_libraries(peersync_tests PRIVATE peer_sync_lib)
    add_test(NAME peersync_tests COMMAND peersync_tests)
endif()