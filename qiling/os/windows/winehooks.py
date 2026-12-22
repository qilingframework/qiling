#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""API hooks on the exports of the DLLs of Wine, which run natively in Wine mode.

In the default mode an API is a Python function that stands for the real one, and `ql.os.set_api(name, handler, intercept)`
chooses between replacing it and watching it. With Wine's DLLs the API is real code, so the hooks go on the address of the
export, found by name in every DLL that is mapped:

  CALL  the handler runs instead of the function, with the arguments `(ql, address, name)` of the shim hooks; one that is
        decorated with `winsdkapi` reads its parameters and returns to the caller by itself
  ENTER the handler runs when the function is entered, and the function goes on; `params` is empty, as nothing says how many
        arguments the function takes: read them from the registers
  EXIT  the handler runs when the function returns, with its return value (rax); a value it returns replaces it

Hooks are set up as a DLL is mapped, so `set_api` has to come before the run.
"""

from typing import Mapping

from qiling import Qiling
from qiling.const import QL_INTERCEPT


class WineApiHooks:
    def __init__(self, ql: Qiling) -> None:
        self.ql = ql

    def on_image(self, exports: Mapping[str, int]) -> None:
        """Hook the exports of a DLL that was mapped, that the user asked for by name"""

        apis = self.ql.os.user_defined_api

        for name, address in exports.items():
            if name in apis[QL_INTERCEPT.CALL]:
                self.ql.hook_address(self.__call(name), address)

            else:
                if name in apis[QL_INTERCEPT.ENTER]:
                    self.ql.hook_address(self.__enter(name), address)

                if name in apis[QL_INTERCEPT.EXIT]:
                    self.ql.hook_address(self.__exit(name), address)

    def __call(self, name: str):
        def hook(ql: Qiling) -> None:
            ql.os.user_defined_api[QL_INTERCEPT.CALL][name](ql, ql.arch.regs.arch_pc, name)

        return hook

    def __enter(self, name: str):
        def hook(ql: Qiling) -> None:
            ql.os.user_defined_api[QL_INTERCEPT.ENTER][name](ql, ql.arch.regs.arch_pc, {})

        return hook

    def __exit(self, name: str):
        def hook(ql: Qiling) -> None:
            address = ql.arch.regs.arch_pc
            retaddr = ql.mem.read_ptr(ql.arch.regs.rsp, 8)

            def on_return(ql: Qiling) -> None:
                handle.remove()

                override = ql.os.user_defined_api[QL_INTERCEPT.EXIT][name](ql, address, {}, ql.arch.regs.rax)

                if override is not None:
                    ql.arch.regs.rax = override

            handle = ql.hook_address(on_return, retaddr)

        return hook
