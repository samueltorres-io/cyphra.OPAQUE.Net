using OPAQUE.Net.Types.Results;
using System.Runtime.InteropServices;

namespace OPAQUE.Net.Types.Handles
{
    internal sealed class StartSealedServerLoginResultHandle : BaseHandle<StartSealedServerLoginResult>
    {
        protected override void DoRelease()
        {
            free_start_server_login_result(handle);
        }

        protected override StartSealedServerLoginResult? GetValue()
        {
            string? state = get_start_server_login_response_state(handle).GetAndRelease();
            string? response = get_start_server_login_response_response(handle).GetAndRelease();

            return state is null || response is null
                ? null
                : new StartSealedServerLoginResult(state, response);
        }

        [DllImport("opaque", CallingConvention = CallingConvention.Cdecl)]
        private static extern void free_start_server_login_result(IntPtr handle);

        [DllImport("opaque", CallingConvention = CallingConvention.Cdecl)]
        private static extern StringHandle get_start_server_login_response_state(IntPtr handle);
        [DllImport("opaque", CallingConvention = CallingConvention.Cdecl)]
        private static extern StringHandle get_start_server_login_response_response(IntPtr handle);
    }
}
