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
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>


extern char **environ;

namespace fuzzer {

// Spawned directly rather than through system(3): a fuzz target may run where
// there is no shell (a VM guest whose root holds only its init), and the
// arguments and environment then reach the program as they are, with no shell
// quoting to get wrong.  Returns the exit code, the wait status if the program
// did not exit, or 127, as system(3) does, if it could not be started.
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
  int Err = 0;
  if (Cmd.hasOutputFile())
    Err = posix_spawn_file_actions_addopen(&Actions, STDOUT_FILENO,
                                           Cmd.getOutputFile().c_str(),
                                           O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (!Err && Cmd.isOutAndErrCombined())
    Err = posix_spawn_file_actions_adddup2(&Actions, STDOUT_FILENO,
                                           STDERR_FILENO);
  pid_t Pid;
  if (!Err)
    Err = posix_spawnp(&Pid, Argv[0].c_str(), &Actions, nullptr,
                       ArgvPtrs.data(), EnvPtrs.data());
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
