#!/bin/sh
# autogen.sh — 生成 autotools 构建脚本(autoreconf)
# 用法: ./autogen.sh && ./configure && make
set -e

cd "$(dirname "$0")"

# m4 目录(aclocal 用)
mkdir -p m4 build-aux

autoreconf --install --force

echo "完成: 运行 ./configure && make"
