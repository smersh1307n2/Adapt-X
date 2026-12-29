/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using System.Net;

namespace AdaptX.Net;

public static class AdaptXNetExtensions
{
    public static IPEndPoint ToEndPoint(this byte[] addr)
        => new(new IPAddress(new byte[] { addr[0], addr[1], addr[2], addr[3] }), (addr[4] << 8) | addr[5]);
}
