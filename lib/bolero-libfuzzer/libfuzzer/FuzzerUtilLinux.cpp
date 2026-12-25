//===- FuzzerUtilLinux.cpp - Misc utils for Linux. ------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
// Misc utils for Linux.
//===----------------------------------------------------------------------===//
#include "FuzzerPlatform.h"
#if LIBFUZZER_LINUX || LIBFUZZER_NETBSD || LIBFUZZER_FREEBSD ||                \
    LIBFUZZER_EMSCRIPTEN
#include "FuzzerCommand.h"
#include "FuzzerIO.h"

#include <errno.h>
#include <fcntl.h>
#include <mutex>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>


extern char **environ;

namespace fuzzer {

// Match system(3) while waiting for children. Signal dispositions are
// process-wide, so the first waiter ignores SIGINT and SIGQUIT and the last
// restores the original handlers.
class IgnoreInterrupts {
public:
  IgnoreInterrupts() {
    std::lock_guard<std::mutex> Lock(Mutex);
    if (Waiting++)
      return;
    struct sigaction Ignore = {};
    Ignore.sa_handler = SIG_IGN;
    sigaction(SIGINT, &Ignore, &OldInt);
    sigaction(SIGQUIT, &Ignore, &OldQuit);
  }
  ~IgnoreInterrupts() {
    std::lock_guard<std::mutex> Lock(Mutex);
    if (--Waiting)
      return;
    sigaction(SIGINT, &OldInt, nullptr);
    sigaction(SIGQUIT, &OldQuit, nullptr);
  }
  // Reset signals in the child unless the parent already ignored them
  // before the first wait.
  sigset_t childDefaults() const {
    sigset_t Set;
    sigemptyset(&Set);
    if (!isIgnored(OldInt))
      sigaddset(&Set, SIGINT);
    if (!isIgnored(OldQuit))
      sigaddset(&Set, SIGQUIT);
    return Set;
  }

private:
  static bool isIgnored(const struct sigaction &Action) {
    return !(Action.sa_flags & SA_SIGINFO) && Action.sa_handler == SIG_IGN;
  }
  static std::mutex Mutex;
  static int Waiting;
  static struct sigaction OldInt, OldQuit;
};
std::mutex IgnoreInterrupts::Mutex;
int IgnoreInterrupts::Waiting = 0;
struct sigaction IgnoreInterrupts::OldInt, IgnoreInterrupts::OldQuit;

// Spawn directly so workers can run in minimal VM guests without a shell.
// Return the child's exit code, the raw wait status for abnormal termination,
// or 127 if setup, spawn or wait fails.
int ExecuteCommand(const Command &Cmd) {
  auto Argv = Cmd.programArguments();
  if (Argv.empty())
    return 127;
  auto Overrides = Cmd.programEnvironment();
  std::vector<std::string> Env;
  for (char **Var = environ; Var && *Var; ++Var) {
    std::string Entry(*Var);
    std::string Name = Entry.substr(0, Entry.find('='));
    bool Overridden = false;
    for (auto &Override : Overrides)
      Overridden |= Override.first == Name;
    if (!Overridden)
      Env.push_back(Entry);
  }
  for (auto &Override : Overrides)
    Env.push_back(Override.first + "=" + Override.second);

  std::vector<char *> ArgvPtrs, EnvPtrs;
  for (auto &Arg : Argv)
    ArgvPtrs.push_back(const_cast<char *>(Arg.c_str()));
  ArgvPtrs.push_back(nullptr);
  for (auto &Var : Env)
    EnvPtrs.push_back(const_cast<char *>(Var.c_str()));
  EnvPtrs.push_back(nullptr);

  posix_spawn_file_actions_t Actions;
  if (posix_spawn_file_actions_init(&Actions))
    return 127;
  posix_spawnattr_t Attributes;
  if (posix_spawnattr_init(&Attributes)) {
    posix_spawn_file_actions_destroy(&Actions);
    return 127;
  }
  IgnoreInterrupts Ignored;
  sigset_t Defaults = Ignored.childDefaults();
  int Err = posix_spawnattr_setsigdefault(&Attributes, &Defaults);
  if (!Err)
    Err = posix_spawnattr_setflags(&Attributes, POSIX_SPAWN_SETSIGDEF);
  if (!Err && Cmd.hasOutputFile())
    Err = posix_spawn_file_actions_addopen(&Actions, STDOUT_FILENO,
                                           Cmd.getOutputFile().c_str(),
                                           O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (!Err && Cmd.isOutAndErrCombined())
    Err = posix_spawn_file_actions_adddup2(&Actions, STDOUT_FILENO,
                                           STDERR_FILENO);
  pid_t Pid;
  if (!Err)
    Err = posix_spawnp(&Pid, Argv[0].c_str(), &Actions, &Attributes,
                       ArgvPtrs.data(), EnvPtrs.data());
  posix_spawnattr_destroy(&Attributes);
  posix_spawn_file_actions_destroy(&Actions);
  if (Err) {
    Printf("ERROR: could not start %s: %s\n", Argv[0].c_str(), strerror(Err));
    return 127;
  }
  int Status;
  while (waitpid(Pid, &Status, 0) < 0) {
    if (errno != EINTR)
      return 127;
  }
  if (WIFEXITED(Status))
    return WEXITSTATUS(Status);
  return Status;
}

void DiscardOutput(int Fd) {
  FILE* Temp = fopen("/dev/null", "w");
  if (!Temp)
    return;
  dup2(fileno(Temp), Fd);
  fclose(Temp);
}

} // namespace fuzzer

#endif
